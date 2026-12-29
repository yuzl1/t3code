type RandomValues = <T extends ArrayBufferView | null>(array: T) => T;

type CryptoLike = {
  getRandomValues?: RandomValues;
  randomUUID?: () => string;
};

type CryptoGlobal = {
  crypto?: unknown;
};

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

/**
 * Expo's Hermes runtime does not define Web Crypto's global `crypto`. Shared host-proof code
 * reads `globalThis.crypto.getRandomValues` while pairing, so expose Expo's native implementation.
 */
export function installGlobalCrypto(
  target: CryptoGlobal,
  fillRandomBytes: (bytes: Uint8Array) => void,
  randomUUID: () => string,
): void {
  const existing = target.crypto;
  if (isObject(existing) && typeof existing.getRandomValues === "function") return;

  const crypto: CryptoLike = isObject(existing) ? existing : {};
  crypto.getRandomValues = <T extends ArrayBufferView | null>(array: T): T => {
    if (array === null) return array;
    if (!ArrayBuffer.isView(array) || !("length" in array)) {
      throw new TypeError("getRandomValues requires a TypedArray");
    }
    fillRandomBytes(new Uint8Array(array.buffer, array.byteOffset, array.byteLength));
    return array;
  };
  crypto.randomUUID ??= randomUUID;
  target.crypto = crypto;
}
