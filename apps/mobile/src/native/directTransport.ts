import type { DirectTransport } from "@t3tools/client-runtime/platform";
import { requireOptionalNativeModule } from "expo";

// oxlint-disable t3code/no-untranslated-copy -- These protocol errors are internal WebSocket events, not UI copy.
type NativeBytes = ArrayBuffer | ArrayBufferView;

interface NativeScannedDirectEnvironment {
  readonly name: string;
  readonly serviceType: string;
  readonly serviceDomain: string;
  readonly serviceInterface: string;
  readonly connectAddress: string;
  readonly host: string;
  readonly port: number;
  readonly txtJson: string;
  readonly transport: string;
}

interface NativeDirectHttpResponse {
  readonly status: number;
  readonly statusText: string;
  readonly headersJson: string;
  readonly body: NativeBytes;
  readonly url: string;
}

interface NativeEvents {
  readonly open: { readonly id: number };
  readonly message: {
    readonly id: number;
    readonly text?: string;
    readonly data?: NativeBytes;
  };
  readonly error: { readonly id: number; readonly message: string };
  readonly close: {
    readonly id: number;
    readonly code: number;
    readonly reason: string;
    readonly wasClean: boolean;
  };
}

const MAX_PENDING_OUTBOUND_MESSAGES = 128;
const MAX_PENDING_OUTBOUND_BYTES = 2 * 1024 * 1024;
const MAX_SOCKET_REPORTS = 4;

const recentSocketReports: string[] = [];

/** How the last few direct sockets began and ended, newest first; the diagnostics panel shows it. */
export function recentDirectSocketReports(): ReadonlyArray<string> {
  return recentSocketReports;
}

function recordSocketReport(report: string): void {
  recentSocketReports.unshift(report);
  if (recentSocketReports.length > MAX_SOCKET_REPORTS) recentSocketReports.pop();
}

function utf8ByteLength(value: string): number {
  let bytes = 0;
  for (const character of value) {
    const codePoint = character.codePointAt(0)!;
    bytes += codePoint <= 0x7f ? 1 : codePoint <= 0x7ff ? 2 : codePoint <= 0xffff ? 3 : 4;
  }
  return bytes;
}

function describeMessage(message: string | ArrayBuffer): string {
  if (typeof message !== "string") return `${message.byteLength}B binary`;
  const head = message.length > 48 ? `${message.slice(0, 48)}…` : message;
  return `${message.length}B ${head}`;
}

export interface DirectNativeModule {
  scanDirectEnvironments(): Promise<ReadonlyArray<NativeScannedDirectEnvironment>>;
  sendDirectHttp(requestJson: string, body: Uint8Array): Promise<NativeDirectHttpResponse>;
  connectDirect(url: string, headersJson: string, targetJson: string): number;
  /** Answers false when the socket refused the frame; a native build older than the verdict
   * answers nothing, which still means it accepted the frame. */
  sendText(id: number, text: string): boolean | void;
  sendBinary(id: number, bytes: Uint8Array): boolean | void;
  close(id: number, code: number, reason: string): void;
  addListener<K extends keyof NativeEvents>(
    event: K,
    listener: (event: NativeEvents[K]) => void,
  ): { remove(): void };
}

export interface ScannedDirectEnvironment {
  readonly name: string;
  readonly serviceType: string;
  readonly serviceDomain?: string;
  readonly serviceInterface?: string;
  readonly connectAddress?: string;
  readonly host: string;
  readonly port: number;
  readonly txt: Readonly<Record<string, string>>;
  readonly transport: string;
}

export function parseTxtJson(raw: string): Readonly<Record<string, string>> {
  try {
    const value: unknown = JSON.parse(raw);
    if (typeof value !== "object" || value === null || Array.isArray(value)) return {};
    return Object.fromEntries(
      Object.entries(value).filter(
        (entry): entry is [string, string] => typeof entry[1] === "string",
      ),
    );
  } catch {
    return {};
  }
}

function toArrayBuffer(bytes: NativeBytes | undefined): ArrayBuffer {
  if (bytes === undefined) return new ArrayBuffer(0);
  if (bytes instanceof ArrayBuffer) return bytes;
  const view = bytes as ArrayBufferView;
  return view.buffer.slice(view.byteOffset, view.byteOffset + view.byteLength) as ArrayBuffer;
}

function directTargetJson(target: DirectTransport.DirectTransportTarget): string {
  const service = target.service;
  return JSON.stringify({
    hostKeyFingerprint: target.hostKeyFingerprint ?? "",
    tlsTrust: target.tlsTrust ?? "",
    transport: target.transport ?? "",
    serviceName: service?.serviceName ?? "",
    serviceType: service?.serviceType ?? "",
    serviceDomain: service?.serviceDomain ?? "",
    serviceInterface: service?.serviceInterface ?? "",
    connectAddress: service?.connectAddress ?? "",
  });
}

function requestJson(request: DirectTransport.NativeDirectHttpRequest): string {
  const target = request.target;
  const service = target.service;
  return JSON.stringify({
    url: request.url,
    method: request.method,
    headersJson: JSON.stringify(request.headers),
    hostKeyFingerprint: target.hostKeyFingerprint ?? "",
    tlsTrust: target.tlsTrust ?? "",
    transport: target.transport ?? "",
    serviceName: service?.serviceName ?? "",
    serviceType: service?.serviceType ?? "",
    serviceDomain: service?.serviceDomain ?? "",
    serviceInterface: service?.serviceInterface ?? "",
    connectAddress: service?.connectAddress ?? "",
  });
}

class DirectWebSocketConnection implements DirectTransport.NativeDirectWebSocket {
  readonly #native: DirectNativeModule;
  readonly #id: number;
  readonly #url: string;
  readonly #onClose: (id: number) => void;
  #onOpened: (() => void) | undefined;
  #onMessage: ((data: string | ArrayBuffer) => void) | undefined;
  #onError: ((message: string) => void) | undefined;
  #onClosed: (() => void) | undefined;
  #opened = false;
  #closed = false;
  #pendingMessages: Array<string | ArrayBuffer> = [];
  #pendingBytes = 0;
  #pendingOutbound: Array<string | ArrayBuffer> = [];
  #pendingOutboundBytes = 0;
  #startedAt = Date.now();
  #inbound = 0;
  #outbound = 0;
  #trail: string[] = [];
  #reported = false;

  constructor(native: DirectNativeModule, id: number, url: string, onClose: (id: number) => void) {
    this.#native = native;
    this.#id = id;
    this.#url = url;
    this.#onClose = onClose;
  }

  send(data: string | ArrayBuffer): Promise<void> {
    if (this.#closed) return Promise.reject(new Error("WebSocket is closed."));
    if (!this.#opened) {
      const bytes = typeof data === "string" ? utf8ByteLength(data) : data.byteLength;
      if (
        this.#pendingOutbound.length >= MAX_PENDING_OUTBOUND_MESSAGES ||
        this.#pendingOutboundBytes + bytes > MAX_PENDING_OUTBOUND_BYTES
      ) {
        this.handleError("WebSocket send buffer is full.");
        return Promise.reject(new Error("WebSocket send buffer is full."));
      }
      const copy = typeof data === "string" ? data : data.slice(0);
      this.#pendingOutbound.push(copy);
      this.#pendingOutboundBytes += bytes;
      return Promise.resolve();
    }
    try {
      this.#sendNow(data);
      return Promise.resolve();
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : String(cause);
      this.handleError(message);
      return Promise.reject(new Error(message));
    }
  }

  close(): void {
    if (this.#closed) return;
    this.#mark("close() requested");
    this.#closed = true;
    this.#pendingOutbound.length = 0;
    this.#pendingOutboundBytes = 0;
    this.#pendingMessages.length = 0;
    this.#pendingBytes = 0;
    this.#onClose(this.#id);
    this.#native.close(this.#id, 1000, "");
    this.#finishReport();
  }

  setOnOpened(listener: (() => void) | undefined): void {
    this.#onOpened = listener;
    if (this.#opened && !this.#closed) listener?.();
  }

  setOnMessage(listener: ((data: string | ArrayBuffer) => void) | undefined): void {
    this.#onMessage = listener;
    if (listener === undefined || !this.#opened || this.#closed) return;
    for (const message of this.#pendingMessages.splice(0)) listener(message);
    this.#pendingBytes = 0;
  }

  setOnError(listener: ((message: string) => void) | undefined): void {
    this.#onError = listener;
  }

  setOnClosed(listener: (() => void) | undefined): void {
    this.#onClosed = listener;
  }

  handleOpen(): void {
    if (this.#closed || this.#opened) return;
    this.#opened = true;
    this.#mark("upgraded");
    this.#onOpened?.();
    try {
      for (const message of this.#pendingOutbound.splice(0)) {
        this.#sendNow(message);
      }
      this.#pendingOutboundBytes = 0;
    } catch (cause) {
      this.handleError(cause instanceof Error ? cause.message : String(cause));
      return;
    }
    if (this.#onMessage !== undefined) {
      for (const message of this.#pendingMessages.splice(0)) {
        this.#onMessage(message);
      }
      this.#pendingBytes = 0;
    }
  }

  handleMessage(text: string | undefined, data: NativeBytes | undefined): void {
    if (this.#closed) return;
    const message = text ?? toArrayBuffer(data);
    this.#inbound += 1;
    if (this.#inbound <= 3) {
      this.#mark(`in #${this.#inbound} ${describeMessage(message)}`);
    }
    if (!this.#opened || this.#onMessage === undefined) {
      const size = typeof message === "string" ? message.length : message.byteLength;
      if (this.#pendingMessages.length >= 64 || this.#pendingBytes + size > 1_048_576) {
        this.#onError?.("WebSocket receive buffer is full.");
        return;
      }
      this.#pendingMessages.push(message);
      this.#pendingBytes += size;
      return;
    }
    this.#onMessage(message);
  }

  handleError(message: string): void {
    if (this.#closed) return;
    this.#mark(`error ${message}`);
    this.#onError?.(message);
  }

  handleClose(code: number, reason: string, wasClean: boolean): void {
    if (this.#closed) return;
    this.#mark(
      `close code=${code} clean=${String(wasClean)} reason=${reason.length > 0 ? reason : "-"}`,
    );
    this.#closed = true;
    this.#pendingOutbound.length = 0;
    this.#pendingOutboundBytes = 0;
    this.#pendingMessages.length = 0;
    this.#pendingBytes = 0;
    this.#finishReport();
    this.#onClosed?.();
  }

  #mark(entry: string): void {
    if (this.#trail.length >= 16) return;
    this.#trail.push(`+${Date.now() - this.#startedAt}ms ${entry}`);
  }

  #finishReport(): void {
    if (this.#reported) return;
    this.#reported = true;
    const url = this.#url.split("?")[0] ?? this.#url;
    recordSocketReport(
      `${url} | ${this.#trail.join(" > ")} | ${this.#inbound} in, ${this.#outbound} out`,
    );
  }

  #sendNow(data: string | ArrayBuffer): void {
    const accepted =
      typeof data === "string"
        ? this.#native.sendText(this.#id, data)
        : this.#native.sendBinary(this.#id, new Uint8Array(data));
    if (accepted === false) throw new Error("WebSocket is not open or its send buffer is full.");
    this.#outbound += 1;
  }
}

export class DirectSockets {
  readonly #native: DirectNativeModule;
  readonly #open = new Map<number, DirectWebSocketConnection>();
  readonly #subscriptions: ReadonlyArray<{ remove(): void }>;

  constructor(native: DirectNativeModule) {
    this.#native = native;
    this.#subscriptions = [
      native.addListener("open", (event) => this.#open.get(event.id)?.handleOpen()),
      native.addListener("message", (event) =>
        this.#open.get(event.id)?.handleMessage(event.text, event.data),
      ),
      native.addListener("error", (event) => this.#open.get(event.id)?.handleError(event.message)),
      native.addListener("close", (event) =>
        this.#open.get(event.id)?.handleClose(event.code, event.reason, event.wasClean),
      ),
    ];
  }

  open(
    url: string,
    headers: Readonly<Record<string, string>>,
    target: DirectTransport.DirectTransportTarget,
  ): DirectTransport.NativeDirectWebSocket {
    const id = this.#native.connectDirect(url, JSON.stringify(headers), directTargetJson(target));
    const connection = new DirectWebSocketConnection(this.#native, id, url, (closedId) =>
      this.#open.delete(closedId),
    );
    this.#open.set(id, connection);
    return connection;
  }

  dispose(): void {
    for (const subscription of this.#subscriptions) subscription.remove();
    for (const [id, connection] of this.#open) {
      connection.close();
      this.#open.delete(id);
    }
  }
}

export function createDirectTransportBridge(
  native: DirectNativeModule,
): DirectTransport.NativeDirectTransportBridge {
  const sockets = new DirectSockets(native);
  return {
    sendHttp: async (request) => {
      const response = await native.sendDirectHttp(
        requestJson(request),
        new Uint8Array(request.body),
      );
      return {
        status: response.status,
        statusText: response.statusText,
        headers: parseTxtJson(response.headersJson),
        body: toArrayBuffer(response.body),
        url: response.url,
      };
    },
    openWebSocket: (url, headers, target) => sockets.open(url, headers, target),
  };
}

const native = requireOptionalNativeModule<DirectNativeModule>("T3WebSocket");

export const directNativeModule =
  native !== null &&
  typeof native.scanDirectEnvironments === "function" &&
  typeof native.sendDirectHttp === "function" &&
  typeof native.connectDirect === "function"
    ? native
    : null;

export const directTransportBridge =
  directNativeModule === null ? null : createDirectTransportBridge(directNativeModule);

export async function scanDirectEnvironments(): Promise<ReadonlyArray<ScannedDirectEnvironment>> {
  if (directNativeModule === null) return [];
  const services = await directNativeModule.scanDirectEnvironments();
  return services.map((service) => ({
    name: service.name,
    serviceType: service.serviceType,
    ...(service.serviceDomain.length > 0 ? { serviceDomain: service.serviceDomain } : {}),
    ...(service.serviceInterface.length > 0 ? { serviceInterface: service.serviceInterface } : {}),
    ...(service.connectAddress.length > 0 ? { connectAddress: service.connectAddress } : {}),
    host: service.host,
    port: service.port,
    txt: parseTxtJson(service.txtJson),
    transport: service.transport,
  }));
}
