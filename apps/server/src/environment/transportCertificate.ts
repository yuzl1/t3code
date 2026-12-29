// oxlint-disable effecttsgo/node-builtin-import, effecttsgo/global-date -- X.509 and SPKI encoding operate on Node crypto and certificate validity Dates.
import * as NodeCrypto from "node:crypto";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";

import * as ServerSecretStore from "../auth/ServerSecretStore.ts";

const OID_ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2";
const OID_COMMON_NAME = "2.5.4.3";
const OID_KEY_USAGE = "2.5.29.15";
const OID_EXT_KEY_USAGE = "2.5.29.37";
const OID_SUBJECT_ALT_NAME = "2.5.29.17";
const OID_SERVER_AUTH = "1.3.6.1.5.5.7.3.1";

function derLength(length: number): Buffer {
  if (length < 0x80) return Buffer.from([length]);
  const bytes: Array<number> = [];
  let remaining = length;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining = Math.floor(remaining / 256);
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function der(tag: number, ...content: ReadonlyArray<Buffer>): Buffer {
  const body = Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
}

function sequence(...content: ReadonlyArray<Buffer>): Buffer {
  return der(0x30, ...content);
}

function set(...content: ReadonlyArray<Buffer>): Buffer {
  return der(0x31, ...content);
}

function integerBytes(bytes: Buffer): Buffer {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start += 1;
  let positive = bytes.subarray(start);
  if ((positive[0]! & 0x80) !== 0) {
    positive = Buffer.concat([Buffer.from([0x00]), positive]);
  }
  return der(0x02, positive);
}

function integerSmall(value: number): Buffer {
  return integerBytes(Buffer.from([value]));
}

function oid(dotted: string): Buffer {
  const arcs = dotted.split(".").map((part) => Number(part));
  const out: Array<number> = [arcs[0]! * 40 + arcs[1]!];
  for (const arc of arcs.slice(2)) {
    if (arc < 128) {
      out.push(arc);
      continue;
    }
    const chunks: Array<number> = [];
    let value = arc;
    while (value > 0) {
      chunks.unshift(value & 0x7f);
      value = Math.floor(value / 128);
    }
    for (let index = 0; index < chunks.length; index += 1) {
      out.push(index === chunks.length - 1 ? chunks[index]! : chunks[index]! | 0x80);
    }
  }
  return der(0x06, Buffer.from(out));
}

function utf8(value: string): Buffer {
  return der(0x0c, Buffer.from(value, "utf8"));
}

function boolean(value: boolean): Buffer {
  return der(0x01, Buffer.from([value ? 0xff : 0x00]));
}

function octetString(value: Buffer): Buffer {
  return der(0x04, value);
}

function bitString(value: Buffer): Buffer {
  return der(0x03, Buffer.concat([Buffer.from([0x00]), value]));
}

function context(tag: number, content: Buffer, constructed: boolean): Buffer {
  return der((constructed ? 0xa0 : 0x80) | tag, content);
}

function time(value: Date): Buffer {
  const iso = value.toISOString();
  const year = value.getUTCFullYear();
  const compact = iso
    .replace(/[-:]/g, "")
    .replace("T", "")
    .replace(/\.\d{3}Z$/, "Z");
  return year >= 1950 && year <= 2049
    ? der(0x17, Buffer.from(compact.slice(2), "ascii"))
    : der(0x18, Buffer.from(compact, "ascii"));
}

function name(commonName: string): Buffer {
  return sequence(set(sequence(oid(OID_COMMON_NAME), utf8(commonName))));
}

function extension(extensionOid: string, critical: boolean, value: Buffer): Buffer {
  return sequence(oid(extensionOid), ...(critical ? [boolean(true)] : []), octetString(value));
}

function sha256Hex(value: Buffer): string {
  return NodeCrypto.createHash("sha256").update(value).digest("hex");
}

export interface TransportKeyMaterial {
  readonly privateKeyPem: string;
  readonly publicKeyDer: Buffer;
  readonly hostKeyFingerprint: string;
}

function createTransportKeyMaterial(): TransportKeyMaterial {
  const { privateKey, publicKey } = NodeCrypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const publicKeyDer = publicKey.export({ type: "spki", format: "der" });
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyDer,
    hostKeyFingerprint: sha256Hex(publicKeyDer),
  };
}

export interface TransportCertificateMaterial {
  readonly certificatePem: string;
  readonly certificateDer: Buffer;
  readonly certificateFingerprint: string;
}

function issueTransportCertificate(input: {
  readonly privateKeyPem: string;
  readonly commonName: string;
  readonly now?: Date;
}): TransportCertificateMaterial {
  const now = input.now ?? new Date();
  const notBefore = new Date(now.getTime() - 24 * 60 * 60 * 1000);
  // A long-lived self-signed certificate is safe because clients pin its fingerprint after pairing.
  const notAfter = new Date(now.getTime() + 10 * 365 * 24 * 60 * 60 * 1000);
  const privateKey = NodeCrypto.createPrivateKey(input.privateKeyPem);
  const publicKey = NodeCrypto.createPublicKey(privateKey);
  const spki = publicKey.export({ type: "spki", format: "der" });
  const signatureAlgorithm = sequence(oid(OID_ECDSA_WITH_SHA256));
  const subject = name(input.commonName);
  const serial = NodeCrypto.randomBytes(16);
  serial[0] = serial[0]! & 0x7f;
  if (serial[0] === 0) serial[0] = 1;

  const keyUsage = bitString(Buffer.from([0x80]));
  const extendedKeyUsage = sequence(oid(OID_SERVER_AUTH));
  const subjectAltName = sequence(
    context(2, Buffer.from("localhost", "ascii"), false),
    context(2, Buffer.from("t3code.local", "ascii"), false),
    context(7, Buffer.from([127, 0, 0, 1]), false),
  );
  const extensions = context(
    3,
    sequence(
      extension(OID_KEY_USAGE, true, keyUsage),
      extension(OID_EXT_KEY_USAGE, false, extendedKeyUsage),
      extension(OID_SUBJECT_ALT_NAME, false, subjectAltName),
    ),
    true,
  );

  const tbsCertificate = sequence(
    context(0, integerSmall(2), true),
    integerBytes(serial),
    signatureAlgorithm,
    subject,
    sequence(time(notBefore), time(notAfter)),
    subject,
    spki,
    extensions,
  );
  const signature = NodeCrypto.sign("sha256", tbsCertificate, privateKey);
  const certificateDer = sequence(tbsCertificate, signatureAlgorithm, bitString(signature));
  const parsed = new NodeCrypto.X509Certificate(certificateDer);
  if (!parsed.verify(publicKey)) {
    throw new Error("Generated direct transport certificate failed self-verification.");
  }
  const certificatePem = `-----BEGIN CERTIFICATE-----\n${certificateDer
    .toString("base64")
    .match(/.{1,64}/g)!
    .join("\n")}\n-----END CERTIFICATE-----\n`;
  return {
    certificatePem,
    certificateDer,
    certificateFingerprint: sha256Hex(certificateDer),
  };
}

export const DIRECT_TRANSPORT_IDENTITY_SECRET = "direct-transport-identity";

const MAX_PERSISTED_TRANSPORT_IDENTITY_BYTES = 64 * 1024;
const SHA256_HEX = /^[0-9a-f]{64}$/;

export interface PersistedDirectTransportIdentity {
  readonly version: 1;
  readonly privateKeyPem: string;
  readonly certificatePem: string;
  readonly hostKeyFingerprint: string;
  readonly certificateFingerprint: string;
}

export class DirectTransportIdentityError extends Schema.TaggedError<DirectTransportIdentityError>()(
  "DirectTransportIdentityError",
  {
    operation: Schema.Literals(["decode", "validate", "generate", "initialize"]),
    cause: Schema.optional(Schema.Defect()),
  },
) {
  override get message(): string {
    return `Direct transport identity ${this.operation} failed; the stored identity was not replaced.`;
  }
}

function invalidIdentity(reason: string): never {
  throw new Error(reason);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function createDirectTransportIdentity(
  now: Date = new Date(),
): PersistedDirectTransportIdentity {
  const key = createTransportKeyMaterial();
  const certificate = issueTransportCertificate({
    privateKeyPem: key.privateKeyPem,
    commonName: "T3 Code Direct",
    now,
  });
  return {
    version: 1,
    privateKeyPem: key.privateKeyPem,
    certificatePem: certificate.certificatePem,
    hostKeyFingerprint: key.hostKeyFingerprint,
    certificateFingerprint: certificate.certificateFingerprint,
  };
}

export function validateDirectTransportIdentity(
  value: unknown,
  now: Date = new Date(),
): PersistedDirectTransportIdentity {
  if (!isRecord(value) || value.version !== 1) {
    invalidIdentity("unsupported transport identity format");
  }
  const { privateKeyPem, certificatePem, hostKeyFingerprint, certificateFingerprint } = value;
  if (
    typeof privateKeyPem !== "string" ||
    typeof certificatePem !== "string" ||
    typeof hostKeyFingerprint !== "string" ||
    typeof certificateFingerprint !== "string" ||
    !SHA256_HEX.test(hostKeyFingerprint) ||
    !SHA256_HEX.test(certificateFingerprint)
  ) {
    invalidIdentity("transport identity fields are invalid");
  }

  const key = NodeCrypto.createPrivateKey(privateKeyPem);
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    invalidIdentity("transport key is not P-256");
  }
  const publicKey = NodeCrypto.createPublicKey(key);
  const certificate = new NodeCrypto.X509Certificate(certificatePem);
  if (
    !certificate.checkPrivateKey(key) ||
    !certificate.verify(publicKey) ||
    certificate.issuer !== certificate.subject
  ) {
    invalidIdentity("transport certificate does not match its private key");
  }
  const computedHostKeyFingerprint = sha256Hex(publicKey.export({ type: "spki", format: "der" }));
  const computedCertificateFingerprint = sha256Hex(certificate.raw);
  if (
    computedHostKeyFingerprint !== hostKeyFingerprint ||
    computedCertificateFingerprint !== certificateFingerprint
  ) {
    invalidIdentity("transport identity fingerprints do not match their key material");
  }
  const validFrom = Date.parse(certificate.validFrom);
  const validTo = Date.parse(certificate.validTo);
  const nowMs = now.getTime();
  if (
    !Number.isFinite(validFrom) ||
    !Number.isFinite(validTo) ||
    nowMs < validFrom ||
    nowMs >= validTo
  ) {
    invalidIdentity("transport certificate is outside its validity window");
  }
  return {
    version: 1,
    privateKeyPem,
    certificatePem,
    hostKeyFingerprint,
    certificateFingerprint,
  };
}

function decodePersistedDirectTransportIdentity(
  bytes: Uint8Array,
): PersistedDirectTransportIdentity {
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_PERSISTED_TRANSPORT_IDENTITY_BYTES) {
    invalidIdentity("transport identity has an invalid size");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    invalidIdentity("transport identity is not valid JSON");
  }
  return validateDirectTransportIdentity(parsed);
}

const encodePersistedDirectTransportIdentity = (identity: PersistedDirectTransportIdentity) =>
  new TextEncoder().encode(`${JSON.stringify(identity)}\n`);

const decodeIdentity = (bytes: Uint8Array) =>
  Effect.try({
    try: () => decodePersistedDirectTransportIdentity(bytes),
    catch: (cause) => new DirectTransportIdentityError({ operation: "decode", cause }),
  });

const createIdentity = Effect.try({
  try: () => createDirectTransportIdentity(),
  catch: (cause) => new DirectTransportIdentityError({ operation: "generate", cause }),
});

export const loadOrCreateDirectTransportIdentity = Effect.fn(
  "transportCertificate.loadOrCreateDirectTransportIdentity",
)(function* (secrets: Pick<ServerSecretStore.ServerSecretStore["Service"], "get" | "create">) {
  const existing = yield* secrets.get(DIRECT_TRANSPORT_IDENTITY_SECRET);
  if (Option.isSome(existing)) {
    return yield* decodeIdentity(existing.value);
  }

  const generated = yield* createIdentity;
  yield* secrets
    .create(DIRECT_TRANSPORT_IDENTITY_SECRET, encodePersistedDirectTransportIdentity(generated))
    .pipe(
      Effect.catchIf(ServerSecretStore.isSecretStoreError, (error) =>
        ServerSecretStore.isSecretAlreadyExistsError(error) ? Effect.void : Effect.fail(error),
      ),
    );
  const winner = yield* secrets.get(DIRECT_TRANSPORT_IDENTITY_SECRET);
  if (Option.isNone(winner)) {
    return yield* new DirectTransportIdentityError({ operation: "initialize" });
  }
  return yield* decodeIdentity(winner.value);
});
