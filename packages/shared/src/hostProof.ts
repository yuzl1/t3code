import { p256 } from "@noble/curves/nist";
import { sha256 } from "@noble/hashes/sha2";
import {
  HOST_IDENTITY_FINGERPRINT_PATTERN,
  HOST_PROOF_NONCE_PATTERN,
  HostProofResult,
  type HostProof as HostProofType,
} from "@t3tools/contracts/hostProof";
import * as Base64Url from "effect/encoding/Base64Url";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";

import { stableStringify } from "./relaySigning.ts";

const HOST_PROOF_VERSION = 1;
const HOST_PROOF_DOMAIN = "t3code-host-proof-v1";
const NONCE_BYTES = 24;
const P256_SIGNATURE_BYTES = 64;
const P256_PUBLIC_KEY_BYTES = 65;

export type HostProofVerificationFailureCode =
  | "unavailable"
  | "malformed"
  | "environment_mismatch"
  | "nonce_mismatch"
  | "fingerprint_mismatch"
  | "invalid_signature";

export type HostProofVerificationResult =
  | { readonly ok: true; readonly hostKeyFingerprint: string }
  | {
      readonly ok: false;
      readonly code: HostProofVerificationFailureCode;
      readonly reason: string;
    };

const decodeHostProof = Schema.decodeUnknownOption(HostProofResult);

function toHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

function decodeCanonicalBase64Url(value: string): Uint8Array | null {
  const decoded = Base64Url.decode(value);
  if (Result.isFailure(decoded)) return null;
  return Base64Url.encode(decoded.success) === value ? decoded.success : null;
}

/** Canonical bytes signed by a host to prove possession of its pinned P-256 key. */
export function hostProofSigningInput(input: {
  readonly environmentId: string;
  readonly hostKeyFingerprint: string;
  readonly nonce: string;
}): Uint8Array {
  const canonical = stableStringify({
    domain: HOST_PROOF_DOMAIN,
    environmentId: input.environmentId,
    hostKeyFingerprint: input.hostKeyFingerprint,
    nonce: input.nonce,
    version: HOST_PROOF_VERSION,
  });
  return new TextEncoder().encode(canonical);
}

/** A fresh client-chosen challenge nonce (192 bits of entropy, base64url). */
export function createHostProofNonce(
  randomValues: (bytes: Uint8Array<ArrayBuffer>) => Uint8Array<ArrayBuffer> = (bytes) =>
    globalThis.crypto.getRandomValues(bytes),
): string {
  return Base64Url.encode(randomValues(new Uint8Array(NONCE_BYTES)));
}

/** The P-256 uncompressed point at the end of a SubjectPublicKeyInfo DER structure. */
function publicKeyPointFromSpki(spki: Uint8Array): Uint8Array | null {
  if (spki.byteLength < P256_PUBLIC_KEY_BYTES) return null;
  const point = spki.subarray(spki.byteLength - P256_PUBLIC_KEY_BYTES);
  return point[0] === 0x04 ? point : null;
}

export function verifyHostProof(input: {
  readonly proof: unknown;
  readonly expectedEnvironmentId: string;
  readonly expectedNonce: string;
  readonly expectedHostKeyFingerprint?: string;
}): HostProofVerificationResult {
  const decoded = decodeHostProof(input.proof);
  if (Option.isNone(decoded)) {
    return { ok: false, code: "malformed", reason: "Host proof is malformed." };
  }
  if (decoded.value._tag !== "HostProof") {
    return { ok: false, code: "unavailable", reason: "The host has no transport identity." };
  }
  const proof: HostProofType = decoded.value;
  if (
    proof.version !== HOST_PROOF_VERSION ||
    !HOST_PROOF_NONCE_PATTERN.test(proof.nonce) ||
    !HOST_IDENTITY_FINGERPRINT_PATTERN.test(proof.hostKeyFingerprint)
  ) {
    return { ok: false, code: "malformed", reason: "Host proof fields are invalid." };
  }
  if (proof.environmentId !== input.expectedEnvironmentId) {
    return {
      ok: false,
      code: "environment_mismatch",
      reason: "Host proof names a different environment.",
    };
  }
  if (proof.nonce !== input.expectedNonce) {
    return { ok: false, code: "nonce_mismatch", reason: "Host proof answered another challenge." };
  }
  if (
    input.expectedHostKeyFingerprint !== undefined &&
    proof.hostKeyFingerprint !== input.expectedHostKeyFingerprint
  ) {
    return {
      ok: false,
      code: "fingerprint_mismatch",
      reason: "Host key fingerprint does not match the pinned device.",
    };
  }

  const spki = decodeCanonicalBase64Url(proof.publicKeySpki);
  const signature = decodeCanonicalBase64Url(proof.signature);
  const point = spki === null ? null : publicKeyPointFromSpki(spki);
  if (
    spki === null ||
    signature === null ||
    point === null ||
    signature.byteLength !== P256_SIGNATURE_BYTES
  ) {
    return { ok: false, code: "malformed", reason: "Host proof key or signature is malformed." };
  }
  if (toHex(sha256(spki)) !== proof.hostKeyFingerprint) {
    return {
      ok: false,
      code: "fingerprint_mismatch",
      reason: "Host proof public key does not match its fingerprint.",
    };
  }
  try {
    const verified = p256.verify(signature, sha256(hostProofSigningInput(proof)), point, {
      prehash: false,
      format: "compact",
    });
    if (!verified) {
      return { ok: false, code: "invalid_signature", reason: "Host proof signature is invalid." };
    }
  } catch {
    return { ok: false, code: "invalid_signature", reason: "Host proof signature is invalid." };
  }
  return { ok: true, hostKeyFingerprint: proof.hostKeyFingerprint };
}
