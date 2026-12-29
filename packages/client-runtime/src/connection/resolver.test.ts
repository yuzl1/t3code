import { describe, expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";

import { BearerConnectionCredential } from "./catalog.ts";
import * as ConnectionCredentialStore from "./credentialStore.ts";
import { readBearerCredential } from "./resolver.ts";

function credentialStore(entries: ReadonlyMap<string, string>) {
  const credentials = new Map(entries);
  const writes: Array<{ readonly id: string; readonly token: string }> = [];
  const service = ConnectionCredentialStore.make({
    get: (id) =>
      Effect.sync(() =>
        Option.map(
          Option.fromNullishOr(credentials.get(id)),
          (token) => new BearerConnectionCredential({ token }),
        ),
      ),
    put: (id, credential) =>
      Effect.sync(() => {
        if (credential._tag !== "BearerConnectionCredential") return;
        credentials.set(id, credential.token);
        writes.push({ id, token: credential.token });
      }),
    remove: (id) =>
      Effect.sync(() => {
        credentials.delete(id);
      }),
  });
  return { service, credentials, writes };
}

describe("bearer credential lookup", () => {
  it.effect("prefers the canonical host credential when both are stored", () =>
    Effect.gen(function* () {
      const store = credentialStore(
        new Map([
          ["host:environment-1:key", "canonical-token"],
          ["legacy-id", "legacy-token"],
        ]),
      );
      const credential = yield* readBearerCredential({
        connectionId: "legacy-id",
        canonicalId: "host:environment-1:key",
      }).pipe(
        Effect.provideService(ConnectionCredentialStore.ConnectionCredentialStore, store.service),
      );
      expect(Option.getOrThrow(credential)).toMatchObject({ token: "canonical-token" });
      expect(store.writes).toEqual([]);
    }),
  );

  it.effect("falls back to the legacy credential and copies it to the host key", () =>
    Effect.gen(function* () {
      const store = credentialStore(new Map([["legacy-id", "legacy-token"]]));
      const credential = yield* readBearerCredential({
        connectionId: "legacy-id",
        canonicalId: "host:environment-1:key",
      }).pipe(
        Effect.provideService(ConnectionCredentialStore.ConnectionCredentialStore, store.service),
      );
      expect(Option.getOrThrow(credential)).toMatchObject({ token: "legacy-token" });
      expect(store.credentials.get("host:environment-1:key")).toBe("legacy-token");
      expect(store.credentials.get("legacy-id")).toBe("legacy-token");
      expect(store.writes).toEqual([{ id: "host:environment-1:key", token: "legacy-token" }]);
    }),
  );

  it.effect("returns none when neither canonical nor legacy credentials exist", () =>
    Effect.gen(function* () {
      const store = credentialStore(new Map());
      const credential = yield* readBearerCredential({
        connectionId: "legacy-id",
        canonicalId: "host:environment-1:key",
      }).pipe(
        Effect.provideService(ConnectionCredentialStore.ConnectionCredentialStore, store.service),
      );
      expect(Option.isNone(credential)).toBe(true);
      expect(store.writes).toEqual([]);
    }),
  );
});
