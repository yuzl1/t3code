import * as Effect from "effect/Effect";

import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import {
  createHostProofNonce,
  type HostProofVerificationResult,
  verifyHostProof,
} from "@t3tools/shared/hostProof";
import { environmentEndpointUrl } from "./endpoint.ts";
import {
  executeEnvironmentHttpRequest,
  hedgeIdempotentRequest,
  makeEnvironmentHttpApiGroupClient,
} from "../rpc/http.ts";

const DEFAULT_REMOTE_REQUEST_TIMEOUT_MS = 10_000;

export const fetchRemoteEnvironmentDescriptor = Effect.fn(
  "clientRuntime.environment.fetchRemoteEnvironmentDescriptor",
)(function* (input: {
  readonly httpBaseUrl: string;
  readonly timeoutMs?: number;
  readonly hedge?: boolean;
}) {
  const client = yield* makeEnvironmentHttpApiGroupClient(input.httpBaseUrl, "metadata");
  const request = client.descriptor();
  return yield* executeEnvironmentHttpRequest(
    environmentEndpointUrl(input.httpBaseUrl, "/.well-known/t3/environment"),
    input.timeoutMs ?? DEFAULT_REMOTE_REQUEST_TIMEOUT_MS,
    input.hedge === false ? request : hedgeIdempotentRequest(request),
  );
});

export const fetchRemoteHostProof = Effect.fn("clientRuntime.environment.fetchRemoteHostProof")(
  function* (input: {
    readonly httpBaseUrl: string;
    readonly expectedEnvironmentId: EnvironmentId;
    readonly expectedHostKeyFingerprint?: string;
    readonly timeoutMs?: number;
  }) {
    const nonce = createHostProofNonce();
    const client = yield* makeEnvironmentHttpApiGroupClient(input.httpBaseUrl, "metadata");
    const proof = yield* executeEnvironmentHttpRequest(
      environmentEndpointUrl(input.httpBaseUrl, "/.well-known/t3/environment/proof"),
      input.timeoutMs ?? DEFAULT_REMOTE_REQUEST_TIMEOUT_MS,
      client.hostProof({
        query: {
          environmentId: input.expectedEnvironmentId,
          nonce,
        },
      }),
    );
    return verifyHostProof({
      proof,
      expectedEnvironmentId: input.expectedEnvironmentId,
      expectedNonce: nonce,
      ...(input.expectedHostKeyFingerprint === undefined
        ? {}
        : { expectedHostKeyFingerprint: input.expectedHostKeyFingerprint }),
    }) satisfies HostProofVerificationResult;
  },
);
