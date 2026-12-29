import type { DirectTlsTrust, ServerDirectEndpointKind } from "@t3tools/contracts/server";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as HttpClient from "effect/http/HttpClient";
import * as Layer from "effect/Layer";
import type * as Socket from "effect/socket/Socket";
import { msg } from "gt-i18n";

import { ConnectionBlockedError, type DirectServiceRoute } from "../connection/model.ts";
import { translatableDetail } from "../errors/translatable.ts";

export interface DirectTransportTarget {
  readonly httpBaseUrl: string;
  readonly hostKeyFingerprint?: string | undefined;
  readonly tlsTrust?: DirectTlsTrust | undefined;
  readonly transport?: ServerDirectEndpointKind | undefined;
  readonly service?: DirectServiceRoute | undefined;
}

export type StandardHttpClient = HttpClient.HttpClient;
export type StandardWebSocketConstructor = Socket.WebSocketConstructor["Service"];

export interface NativeDirectHttpRequest {
  readonly url: string;
  readonly method: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: ArrayBuffer;
  readonly target: DirectTransportTarget;
}

export interface NativeDirectHttpResponse {
  readonly status: number;
  readonly statusText: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: ArrayBuffer;
  readonly url: string;
}

export interface NativeDirectWebSocket {
  readonly send: (data: string | ArrayBuffer) => Promise<void> | void;
  readonly close: () => void;
  readonly setOnOpened: (listener: (() => void) | undefined) => void;
  readonly setOnMessage: (listener: ((data: string | ArrayBuffer) => void) | undefined) => void;
  readonly setOnError: (listener: ((message: string) => void) | undefined) => void;
  readonly setOnClosed: (listener: (() => void) | undefined) => void;
}

export type NativeDirectWebSocketFactory = (
  url: string,
  headers: Readonly<Record<string, string>>,
  target: DirectTransportTarget,
) => NativeDirectWebSocket;

export interface NativeDirectTransportBridge {
  readonly sendHttp: (request: NativeDirectHttpRequest) => Promise<NativeDirectHttpResponse>;
  readonly openWebSocket: NativeDirectWebSocketFactory;
}

const MAX_PENDING_OUTBOUND_MESSAGES = 128;
const MAX_PENDING_OUTBOUND_BYTES = 2 * 1024 * 1024;

type NativeWebSocketListener = (event: Socket.WebSocketEvent) => void;

interface NativeWebSocketSubscription {
  readonly listener: NativeWebSocketListener;
  readonly once: boolean;
}

class NativeDirectWebSocketAdapter implements Socket.WebSocketLike {
  readyState = 0;
  private readonly socket: NativeDirectWebSocket;
  private readonly listeners = new Map<string, Array<NativeWebSocketSubscription>>();
  private readonly pendingOutbound: Array<{
    readonly data: string | ArrayBuffer;
    readonly bytes: number;
  }> = [];
  private pendingOutboundBytes = 0;
  private readonly pendingMessages: Array<string | ArrayBuffer> = [];
  private pendingBytes = 0;
  private opened = false;
  private closed = false;

  constructor(socket: NativeDirectWebSocket) {
    this.socket = socket;
    socket.setOnOpened(() => {
      if (this.closed || this.opened) return;
      this.opened = true;
      this.readyState = 1;
      this.dispatch("open", { type: "open" });
      for (const message of this.pendingOutbound.splice(0)) {
        this.sendNow(message.data);
      }
      this.pendingOutboundBytes = 0;
      for (const message of this.pendingMessages.splice(0)) {
        this.dispatch("message", { type: "message", data: message });
      }
      this.pendingBytes = 0;
    });
    socket.setOnMessage((data) => {
      if (this.closed) return;
      if (!this.opened) {
        const size = typeof data === "string" ? data.length : data.byteLength;
        if (this.pendingMessages.length >= 64 || this.pendingBytes + size > 1_048_576) {
          this.fail("WebSocket receive buffer is full.", 1006);
          return;
        }
        this.pendingMessages.push(data);
        this.pendingBytes += size;
        return;
      }
      this.dispatch("message", { type: "message", data });
    });
    socket.setOnError((message) => {
      if (this.closed) return;
      this.dispatch("error", { type: "error", error: new Error(message) });
    });
    socket.setOnClosed(() => this.finish());
  }

  addEventListener(
    type: "open" | "message" | "error" | "close",
    listener: NativeWebSocketListener,
    options?: { readonly once?: boolean },
  ): void {
    const entries = this.listeners.get(type) ?? [];
    if (entries.some((entry) => entry.listener === listener)) return;
    entries.push({ listener, once: options?.once === true });
    this.listeners.set(type, entries);
  }

  removeEventListener(
    type: "open" | "message" | "error" | "close",
    listener: NativeWebSocketListener,
  ): void {
    const entries = this.listeners.get(type);
    if (entries === undefined) return;
    this.listeners.set(
      type,
      entries.filter((entry) => entry.listener !== listener),
    );
  }

  send(data: string | Uint8Array<ArrayBuffer>): void {
    if (this.readyState >= 2) throw new Error("WebSocket is closed.");
    const encoded =
      typeof data === "string"
        ? data
        : (data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer);
    if (this.readyState !== 1) {
      const bytes =
        typeof encoded === "string"
          ? new TextEncoder().encode(encoded).byteLength
          : encoded.byteLength;
      if (
        this.pendingOutbound.length >= MAX_PENDING_OUTBOUND_MESSAGES ||
        this.pendingOutboundBytes + bytes > MAX_PENDING_OUTBOUND_BYTES
      ) {
        const message = "WebSocket send buffer is full.";
        this.fail(message, 1006);
        throw new Error(message);
      }
      this.pendingOutbound.push({ data: encoded, bytes });
      this.pendingOutboundBytes += bytes;
      return;
    }
    this.sendNow(encoded);
  }

  private sendNow(data: string | ArrayBuffer): void {
    void Promise.resolve(this.socket.send(data)).catch((cause) => {
      this.dispatch("error", {
        type: "error",
        error: cause instanceof Error ? cause : new Error(String(cause)),
      });
    });
  }

  close(code = 1000, reason = ""): void {
    if (this.readyState >= 2) return;
    this.readyState = 2;
    this.pendingOutbound.length = 0;
    this.pendingOutboundBytes = 0;
    this.socket.close();
    this.finish(code, reason);
  }

  private dispatch(type: string, event: Socket.WebSocketEvent): void {
    const entries = this.listeners.get(type);
    if (entries === undefined || entries.length === 0) return;
    this.listeners.set(
      type,
      entries.filter((entry) => !entry.once),
    );
    for (const entry of entries) entry.listener(event);
  }

  private fail(message: string, code: number): void {
    if (this.closed) return;
    this.dispatch("error", { type: "error", error: new Error(message) });
    this.finish(code);
  }

  private finish(code = 1006, reason = ""): void {
    if (this.closed) return;
    this.closed = true;
    this.readyState = 3;
    this.dispatch("close", { type: "close", code, reason });
  }
}

/** Serializes route selection once for native adapters that do not share TypeScript types. */
export function directTransportTargetJson(target: DirectTransportTarget): string {
  return JSON.stringify({
    ...(target.hostKeyFingerprint === undefined
      ? {}
      : { hostKeyFingerprint: target.hostKeyFingerprint }),
    ...(target.tlsTrust === undefined ? {} : { tlsTrust: target.tlsTrust }),
    ...(target.transport === undefined ? {} : { transport: target.transport }),
    ...(target.service === undefined
      ? {}
      : {
          serviceName: target.service.serviceName,
          serviceType: target.service.serviceType,
          serviceDomain: target.service.serviceDomain,
          ...(target.service.serviceInterface === undefined
            ? {}
            : { serviceInterface: target.service.serviceInterface }),
          ...(target.service.connectAddress === undefined
            ? {}
            : { connectAddress: target.service.connectAddress }),
        }),
  });
}

export function needsRouteAwareDirectTransport(target: DirectTransportTarget): boolean {
  return (
    target.hostKeyFingerprint !== undefined ||
    target.tlsTrust !== undefined ||
    target.transport !== undefined ||
    target.service !== undefined
  );
}

function headerRecord(headers: HeadersInit | undefined): Record<string, string> {
  const output: Record<string, string> = {};
  if (headers === undefined) return output;
  new Headers(headers).forEach((value, name) => {
    output[name] = value;
  });
  return output;
}

async function requestBodyArrayBuffer(
  input: RequestInfo | URL,
  init: RequestInit | undefined,
): Promise<{ readonly request: Request; readonly body: ArrayBuffer }> {
  const request = new Request(input, init);
  return {
    request,
    body: request.body === null ? new ArrayBuffer(0) : await request.arrayBuffer(),
  };
}

/**
 * Creates an Effect HTTP client whose requests pass through a native route-aware
 * transport. Fetch semantics, redirects, headers, and bodies remain shared.
 */
export const makeNativeDirectHttpClient = Effect.fn(
  "clientRuntime.directTransport.makeNativeDirectHttpClient",
)(function* (
  sendHttp: NativeDirectTransportBridge["sendHttp"],
  target: DirectTransportTarget,
): Effect.fn.Return<StandardHttpClient> {
  const nativeFetch: typeof globalThis.fetch = async (input, init) => {
    const { request, body } = await requestBodyArrayBuffer(input, init);
    const response = await sendHttp({
      url: request.url,
      method: request.method,
      headers: headerRecord(request.headers),
      body,
      target,
    });
    const emptyStatus =
      response.status === 204 || response.status === 205 || response.status === 304;
    const responseBody = emptyStatus || response.body.byteLength === 0 ? null : response.body;
    const headers = new Headers();
    for (const [name, value] of Object.entries(response.headers)) {
      headers.set(name, value);
    }
    return new Response(responseBody, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  };
  const context = yield* Effect.scoped(
    Layer.build(
      FetchHttpClient.layer.pipe(Layer.provide(Layer.succeed(FetchHttpClient.Fetch, nativeFetch))),
    ),
  );
  return Context.get(context, HttpClient.HttpClient);
});

/** Adapts a native constructor to Effect's WebSocket constructor. */
export function makeNativeDirectWebSocketConstructor(
  openWebSocket: NativeDirectWebSocketFactory,
  target: DirectTransportTarget,
): StandardWebSocketConstructor {
  return (url, options) => {
    const headers =
      options !== undefined && typeof options !== "string" && !Array.isArray(options)
        ? (options.headers ?? {})
        : {};
    return new NativeDirectWebSocketAdapter(openWebSocket(url, headers, target));
  };
}

export class DirectTransport extends Context.Reference<{
  readonly httpClientFor: (
    target: DirectTransportTarget,
    standard: StandardHttpClient,
  ) => Effect.Effect<StandardHttpClient, ConnectionBlockedError>;
  readonly webSocketConstructorFor: (
    target: DirectTransportTarget,
    standard: StandardWebSocketConstructor,
  ) => Effect.Effect<StandardWebSocketConstructor, ConnectionBlockedError>;
}>("@t3tools/client-runtime/platform/directTransport/DirectTransport", {
  defaultValue: () => ({
    httpClientFor: (target, standard) =>
      needsRouteAwareDirectTransport(target)
        ? Effect.fail(directTransportUnsupported())
        : Effect.succeed(standard),
    webSocketConstructorFor: (target, standard) =>
      needsRouteAwareDirectTransport(target)
        ? Effect.fail(directTransportUnsupported())
        : Effect.succeed(standard),
  }),
}) {}

export function directTransportUnsupported() {
  return new ConnectionBlockedError({
    reason: "unsupported",
    ...translatableDetail(
      msg("This client cannot verify the paired host's TLS key on this platform."),
    ),
  });
}
