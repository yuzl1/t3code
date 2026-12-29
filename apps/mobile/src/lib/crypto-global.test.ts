import { describe, expect, it } from "vite-plus/test";

import { installGlobalCrypto } from "./crypto-global";

describe("installGlobalCrypto", () => {
  it("fills only the view's slice and returns the original typed array", () => {
    const target: { crypto?: unknown } = {};
    installGlobalCrypto(
      target,
      (bytes) => bytes.fill(7),
      () => "random-uuid",
    );
    const crypto = target.crypto as {
      getRandomValues<T extends ArrayBufferView | null>(array: T): T;
      randomUUID(): string;
    };

    const buffer = new Uint8Array(8);
    const view = new Uint8Array(buffer.buffer, 2, 4);
    expect(crypto.getRandomValues(view)).toBe(view);
    expect(Array.from(view)).toEqual([7, 7, 7, 7]);
    expect(Array.from(buffer)).toEqual([0, 0, 7, 7, 7, 7, 0, 0]);
    expect(crypto.randomUUID()).toBe("random-uuid");
  });

  it("keeps an existing crypto object and its fields", () => {
    const existing = { subtle: "native" };
    const target: { crypto?: unknown } = { crypto: existing };
    installGlobalCrypto(
      target,
      (bytes) => bytes.fill(1),
      () => "random-uuid",
    );

    expect(target.crypto).toBe(existing);
    expect(existing.subtle).toBe("native");
    expect(typeof (target.crypto as { getRandomValues?: unknown }).getRandomValues).toBe(
      "function",
    );
  });

  it("does not replace a complete native crypto implementation", () => {
    const existing = {
      getRandomValues<T extends ArrayBufferView | null>(array: T): T {
        return array;
      },
    };
    const target: { crypto?: unknown } = { crypto: existing };
    installGlobalCrypto(
      target,
      () => {
        throw new Error("should not be called");
      },
      () => "random-uuid",
    );

    expect(target.crypto).toBe(existing);
  });

  it("rejects non-typed-array inputs", () => {
    const target: { crypto?: unknown } = {};
    installGlobalCrypto(
      target,
      (bytes) => bytes.fill(1),
      () => "random-uuid",
    );
    expect(() =>
      (
        target.crypto as {
          getRandomValues<T extends ArrayBufferView | null>(array: T): T;
        }
      ).getRandomValues([] as never),
    ).toThrow(TypeError);
  });
});
