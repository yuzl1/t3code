// oxlint-disable effecttsgo/node-builtin-import -- Test-only deterministic P-256 proof fixtures use Node crypto.
import * as NodeCrypto from "node:crypto";

import { describe, expect, it } from "@effect/vitest";

import { createHostProofNonce, hostProofSigningInput, verifyHostProof } from "./hostProof.ts";

const ENVIRONMENT_ID = "environment-1";

function fixture(nonce: string, environmentId = ENVIRONMENT_ID) {
  const { privateKey, publicKey } = NodeCrypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const spki = publicKey.export({ type: "spki", format: "der" });
  const hostKeyFingerprint = NodeCrypto.createHash("sha256").update(spki).digest("hex");
  const sign = (overrides: { readonly environmentId?: string; readonly nonce?: string } = {}) =>
    NodeCrypto.sign(
      "sha256",
      hostProofSigningInput({
        environmentId: overrides.environmentId ?? environmentId,
        hostKeyFingerprint,
        nonce: overrides.nonce ?? nonce,
      }),
      { key: privateKey, dsaEncoding: "ieee-p1363" },
    );
  const proof = {
    _tag: "HostProof" as const,
    version: 1 as const,
    environmentId,
    hostKeyFingerprint,
    nonce,
    publicKeySpki: spki.toString("base64url"),
    signature: sign().toString("base64url"),
  };
  return { proof, hostKeyFingerprint, sign };
}

describe("host proof", () => {
  it("verifies a fresh signature and returns the pinned key fingerprint", () => {
    const nonce = createHostProofNonce();
    const { proof, hostKeyFingerprint } = fixture(nonce);
    expect(
      verifyHostProof({
        proof,
        expectedEnvironmentId: ENVIRONMENT_ID,
        expectedNonce: nonce,
        expectedHostKeyFingerprint: hostKeyFingerprint,
      }),
    ).toEqual({ ok: true, hostKeyFingerprint });
  });

  it("rejects another nonce, environment, or pinned fingerprint", () => {
    const nonce = createHostProofNonce();
    const { proof, hostKeyFingerprint } = fixture(nonce);
    expect(
      verifyHostProof({
        proof,
        expectedEnvironmentId: ENVIRONMENT_ID,
        expectedNonce: createHostProofNonce(),
      }),
    ).toMatchObject({ ok: false, code: "nonce_mismatch" });
    expect(
      verifyHostProof({
        proof,
        expectedEnvironmentId: "environment-2",
        expectedNonce: nonce,
      }),
    ).toMatchObject({ ok: false, code: "environment_mismatch" });
    expect(
      verifyHostProof({
        proof,
        expectedEnvironmentId: ENVIRONMENT_ID,
        expectedNonce: nonce,
        expectedHostKeyFingerprint: "0".repeat(64),
      }),
    ).toMatchObject({ ok: false, code: "fingerprint_mismatch" });
    expect(hostKeyFingerprint).not.toBe("0".repeat(64));
  });

  it("rejects a tampered signature or a key that does not match its fingerprint", () => {
    const nonce = createHostProofNonce();
    const { proof, sign } = fixture(nonce);
    const signature = Buffer.from(proof.signature, "base64url");
    signature[0] = signature[0]! ^ 1;
    expect(
      verifyHostProof({
        proof: { ...proof, signature: signature.toString("base64url") },
        expectedEnvironmentId: ENVIRONMENT_ID,
        expectedNonce: nonce,
      }),
    ).toMatchObject({ ok: false, code: "invalid_signature" });

    const other = fixture(nonce);
    expect(
      verifyHostProof({
        proof: { ...other.proof, hostKeyFingerprint: "f".repeat(64) },
        expectedEnvironmentId: ENVIRONMENT_ID,
        expectedNonce: nonce,
      }),
    ).toMatchObject({ ok: false, code: "fingerprint_mismatch" });

    expect(
      verifyHostProof({
        proof: {
          ...proof,
          signature: sign({ nonce: createHostProofNonce() }).toString("base64url"),
        },
        expectedEnvironmentId: ENVIRONMENT_ID,
        expectedNonce: nonce,
      }),
    ).toMatchObject({ ok: false, code: "invalid_signature" });
  });

  it("rejects malformed, unavailable, and non-canonical proofs", () => {
    const nonce = createHostProofNonce();
    const { proof } = fixture(nonce);
    expect(
      verifyHostProof({
        proof: { _tag: "HostProofUnavailable" },
        expectedEnvironmentId: ENVIRONMENT_ID,
        expectedNonce: nonce,
      }),
    ).toMatchObject({ ok: false, code: "unavailable" });
    expect(
      verifyHostProof({
        proof: null,
        expectedEnvironmentId: ENVIRONMENT_ID,
        expectedNonce: nonce,
      }),
    ).toMatchObject({ ok: false, code: "malformed" });
    expect(
      verifyHostProof({
        proof: { ...proof, signature: `${proof.signature}=` },
        expectedEnvironmentId: ENVIRONMENT_ID,
        expectedNonce: nonce,
      }),
    ).toMatchObject({ ok: false, code: "malformed" });
  });
});
