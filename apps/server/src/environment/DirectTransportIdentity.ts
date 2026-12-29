// oxlint-disable effecttsgo/node-builtin-import -- Signing the persisted P-256 host identity uses Node crypto.
import * as NodeCrypto from "node:crypto";

import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { EnvironmentTransportIdentity } from "@t3tools/contracts/environment";
import type { HostProofResult } from "@t3tools/contracts/hostProof";
import { hostProofSigningInput } from "@t3tools/shared/hostProof";
import * as Cause from "effect/Cause";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";

import * as ServerSecretStore from "../auth/ServerSecretStore.ts";
import * as ServerConfig from "../config.ts";
import {
  loadOrCreateDirectTransportIdentity,
  type PersistedDirectTransportIdentity,
} from "./transportCertificate.ts";

export class DirectTransportIdentity extends Context.Service<
  DirectTransportIdentity,
  {
    /** Key material is only exposed to the in-process TLS listener. */
    readonly material: Effect.Effect<Option.Option<PersistedDirectTransportIdentity>>;
    readonly getIdentity: Effect.Effect<Option.Option<EnvironmentTransportIdentity>>;
    readonly signHostProof: (input: {
      readonly environmentId: EnvironmentId;
      readonly nonce: string;
    }) => Effect.Effect<HostProofResult>;
  }
>()("t3/environment/DirectTransportIdentity") {}

export const layer = Layer.effect(
  DirectTransportIdentity,
  Effect.gen(function* () {
    const config = yield* ServerConfig.ServerConfig;
    const secrets = yield* ServerSecretStore.ServerSecretStore;
    const identity = yield* loadOrCreateDirectTransportIdentity(secrets).pipe(
      Effect.asSome,
      Effect.catchCause((cause) =>
        Effect.logWarning(
          "Direct transport identity is invalid; keeping it untouched and leaving discovery off.",
          { cause: Cause.pretty(cause) },
        ).pipe(Effect.as(Option.none<PersistedDirectTransportIdentity>())),
      ),
    );
    const transportIdentity: Option.Option<EnvironmentTransportIdentity> = Option.flatMap(
      identity,
      (value): Option.Option<EnvironmentTransportIdentity> =>
        config.directPort <= 0
          ? Option.none()
          : Option.some({
              hostKeyFingerprint: value.hostKeyFingerprint,
              certificateFingerprint: value.certificateFingerprint,
              tlsPort: config.directPort,
            }),
    );
    const privateKey = Option.map(identity, (value) =>
      NodeCrypto.createPrivateKey(value.privateKeyPem),
    );

    return DirectTransportIdentity.of({
      material: Effect.succeed(identity),
      getIdentity: Effect.succeed(transportIdentity),
      signHostProof: Effect.fn("DirectTransportIdentity.signHostProof")(function* (input) {
        yield* Effect.void;
        if (Option.isNone(identity) || Option.isNone(privateKey)) {
          return { _tag: "HostProofUnavailable" as const };
        }
        const persisted = identity.value;
        const signature = NodeCrypto.sign(
          "sha256",
          hostProofSigningInput({
            environmentId: input.environmentId,
            hostKeyFingerprint: persisted.hostKeyFingerprint,
            nonce: input.nonce,
          }),
          { key: privateKey.value, dsaEncoding: "ieee-p1363" },
        );
        const publicKey = NodeCrypto.createPublicKey(privateKey.value);
        return {
          _tag: "HostProof" as const,
          version: 1 as const,
          environmentId: input.environmentId,
          hostKeyFingerprint: persisted.hostKeyFingerprint,
          nonce: input.nonce,
          publicKeySpki: publicKey.export({ type: "spki", format: "der" }).toString("base64url"),
          signature: signature.toString("base64url"),
        };
      }),
    });
  }),
);
