// oxlint-disable effecttsgo/node-builtin-import -- Test generates a key outside the supported curve.
import * as EffectNodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as NodeCrypto from "node:crypto";

import * as ServerSecretStore from "../auth/ServerSecretStore.ts";
import * as ServerConfig from "../config.ts";
import {
  DIRECT_TRANSPORT_IDENTITY_SECRET,
  DirectTransportIdentityError,
  createDirectTransportIdentity,
  loadOrCreateDirectTransportIdentity,
  validateDirectTransportIdentity,
} from "./transportCertificate.ts";

const layerSecretStore = (prefix: string) =>
  ServerSecretStore.layer.pipe(Layer.provide(ServerConfig.layerTest(process.cwd(), { prefix })));

it.layer(Layer.mergeAll(NodeServices.layer, EffectNodeCrypto.layer))(
  "direct transport identity",
  (it) => {
    it.effect("validates a persistent P-256 identity and keeps it across restarts", () =>
      Effect.gen(function* () {
        const secrets = yield* ServerSecretStore.ServerSecretStore;
        const first = yield* loadOrCreateDirectTransportIdentity(secrets);
        const second = yield* loadOrCreateDirectTransportIdentity(secrets);

        expect(second).toEqual(first);
        expect(first.hostKeyFingerprint).toMatch(/^[0-9a-f]{64}$/);
        expect(first.certificateFingerprint).toMatch(/^[0-9a-f]{64}$/);
        expect(first.hostKeyFingerprint).not.toBe(first.certificateFingerprint);
      }).pipe(Effect.provide(layerSecretStore("t3-direct-cert-persist-"))),
    );

    it.effect("concurrent initializers publish one identity", () =>
      Effect.gen(function* () {
        const secrets = yield* ServerSecretStore.ServerSecretStore;
        const [first, second] = yield* Effect.all(
          [
            loadOrCreateDirectTransportIdentity(secrets),
            loadOrCreateDirectTransportIdentity(secrets),
          ],
          { concurrency: "unbounded" },
        );

        expect(second).toEqual(first);
      }).pipe(Effect.provide(layerSecretStore("t3-direct-cert-concurrent-"))),
    );

    it.effect("fails closed without replacing a tampered identity", () =>
      Effect.gen(function* () {
        const secrets = yield* ServerSecretStore.ServerSecretStore;
        const identity = createDirectTransportIdentity();
        const tampered = {
          ...identity,
          certificateFingerprint: "0".repeat(64),
        };
        const encoded = new TextEncoder().encode(`${JSON.stringify(tampered)}\n`);
        yield* secrets.set(DIRECT_TRANSPORT_IDENTITY_SECRET, encoded);

        const error = yield* loadOrCreateDirectTransportIdentity(secrets).pipe(Effect.flip);
        const persisted = yield* secrets.get(DIRECT_TRANSPORT_IDENTITY_SECRET);

        expect(error).toBeInstanceOf(DirectTransportIdentityError);
        expect(Option.isSome(persisted)).toBe(true);
        if (Option.isNone(persisted)) throw new Error("Expected persisted transport identity");
        expect(persisted.value).toEqual(encoded);
      }).pipe(Effect.provide(layerSecretStore("t3-direct-cert-tampered-"))),
    );

    it("rejects a non-P-256 private key", () => {
      const identity = createDirectTransportIdentity();
      const wrongKey = NodeCrypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" })
        .privateKey.export({ type: "pkcs8", format: "pem" })
        .toString();
      expect(() =>
        validateDirectTransportIdentity({ ...identity, privateKeyPem: wrongKey }),
      ).toThrow();
    });
  },
);
