import { msg } from "gt-i18n";
import * as Effect from "effect/Effect";

import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { fetchRemoteHostProof } from "../environment/descriptor.ts";
import { translatableDetail } from "../errors/translatable.ts";
import { mapRemoteEnvironmentError } from "./errors.ts";
import { ConnectionBlockedError } from "./model.ts";

function hostIdentityMismatchError(detail: string) {
  return new ConnectionBlockedError({
    reason: "configuration",
    ...translatableDetail(detail),
    hop: "server",
  });
}

/**
 * Challenges the host for its transport key before a credential is sent to an
 * address. A host without transport identity remains compatible with older
 * manual pairings, but a discovered or previously pinned host must prove it.
 */
export const verifyRemoteHostIdentity = Effect.fn(
  "clientRuntime.connection.verifyRemoteHostIdentity",
)(function* (input: {
  readonly httpBaseUrl: string;
  readonly expectedEnvironmentId: EnvironmentId;
  readonly expectedHostKeyFingerprint?: string;
  readonly timeoutMs?: number;
}) {
  const result = yield* fetchRemoteHostProof({
    httpBaseUrl: input.httpBaseUrl,
    expectedEnvironmentId: input.expectedEnvironmentId,
    ...(input.expectedHostKeyFingerprint === undefined
      ? {}
      : { expectedHostKeyFingerprint: input.expectedHostKeyFingerprint }),
    ...(input.timeoutMs === undefined ? {} : { timeoutMs: input.timeoutMs }),
  }).pipe(Effect.mapError((error) => mapRemoteEnvironmentError(error, "direct")));
  if (result.ok) return result.hostKeyFingerprint;
  if (result.code === "unavailable" && input.expectedHostKeyFingerprint === undefined) {
    return null;
  }
  return yield* hostIdentityMismatchError(
    result.code === "unavailable"
      ? msg("This address answered without proving the paired device's host identity.")
      : msg("This address does not match the paired device's host identity."),
  );
});
