import * as Schema from "effect/Schema";

import { EnvironmentId, TrimmedNonEmptyString } from "./baseSchemas.ts";

export const HOST_IDENTITY_FINGERPRINT_PATTERN = /^[0-9a-f]{64}$/;
export const HOST_PROOF_NONCE_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;

export const HostIdentityFingerprint = Schema.String.check(
  Schema.isPattern(HOST_IDENTITY_FINGERPRINT_PATTERN),
);
export type HostIdentityFingerprint = typeof HostIdentityFingerprint.Type;

export const HostProofNonce = Schema.String.check(Schema.isPattern(HOST_PROOF_NONCE_PATTERN));
export type HostProofNonce = typeof HostProofNonce.Type;

export const HostProofChallengeQuery = Schema.Struct({
  environmentId: EnvironmentId,
  nonce: HostProofNonce,
});
export type HostProofChallengeQuery = typeof HostProofChallengeQuery.Type;

export const HostProof = Schema.TaggedStruct("HostProof", {
  version: Schema.Literal(1),
  environmentId: EnvironmentId,
  hostKeyFingerprint: HostIdentityFingerprint,
  nonce: HostProofNonce,
  /** Base64url-encoded SubjectPublicKeyInfo DER for the P-256 signing key. */
  publicKeySpki: TrimmedNonEmptyString,
  /** Base64url-encoded 64-byte IEEE P1363 ECDSA signature over the canonical proof input. */
  signature: TrimmedNonEmptyString,
});
export type HostProof = typeof HostProof.Type;

export const HostProofUnavailable = Schema.TaggedStruct("HostProofUnavailable", {});
export type HostProofUnavailable = typeof HostProofUnavailable.Type;

export const HostProofResult = Schema.Union([HostProof, HostProofUnavailable]);
export type HostProofResult = typeof HostProofResult.Type;
