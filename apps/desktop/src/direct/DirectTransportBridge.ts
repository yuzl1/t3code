// oxlint-disable effecttsgo/node-builtin-import, effecttsgo/global-timers, effecttsgo/extends-native-error -- Direct transport owns Node TLS sockets, WebSockets, interface binding, and handshake timeouts.
import * as NodeCrypto from "node:crypto";
import * as NodeHttp from "node:http";
import * as NodeHttps from "node:https";
import * as NodeNet from "node:net";
import * as NodeOS from "node:os";
import * as NodeTls from "node:tls";

import { HOST_IDENTITY_FINGERPRINT_PATTERN } from "@t3tools/contracts/hostProof";
import type {
  DesktopDirectHttpRequest,
  DesktopDirectHttpResponse,
  DesktopDirectRouteTransport,
  DesktopDirectTarget,
  DesktopDirectWebSocketData,
  DesktopDirectWebSocketIpcEvent,
  DesktopDirectWebSocketOpenIpcInput,
  DesktopDirectWebSocketSendIpcInput,
} from "@t3tools/contracts/ipc";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import WebSocket from "ws";

const CONNECT_TIMEOUT_MS = 10_000;
const HTTP_IDLE_TIMEOUT_MS = 30_000;
const WS_HANDSHAKE_TIMEOUT_MS = 10_000;
const MAX_HTTP_BODY_BYTES = 64 * 1024 * 1024;
const MAX_WS_MESSAGE_BYTES = 64 * 1024 * 1024;
const MAX_PENDING_WS_MESSAGES = 128;
const MAX_PENDING_WS_BYTES = 2 * 1024 * 1024;
const MAX_CONNECTIONS_PER_OWNER = 64;
const MAX_CONNECTIONS = 512;

const FORBIDDEN_HEADERS = new Set([
  "connection",
  "content-length",
  "host",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);
const HEADER_NAME_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/u;
const INTERFACE_NAME_PATTERN = /^[A-Za-z0-9_.:-]{1,64}$/u;
const VIRTUAL_INTERFACE_PATTERN =
  /^(?:lo|gif|stf|bridge|vmenet|utun|llw|nan|ap|anpi|feth|vmnet|vboxnet|tun|tap|wg|tailscale)\d*$/u;

export type DirectTransportErrorCode =
  | "invalid-target"
  | "invalid-url"
  | "invalid-header"
  | "body-too-large"
  | "interface-unavailable"
  | "tls-handshake"
  | "certificate-mismatch"
  | "timeout"
  | "network-error"
  | "response-too-large"
  | "connection-limit"
  | "connection-not-found"
  | "websocket-buffer-full"
  | "websocket-unavailable";

const PUBLIC_ERROR_MESSAGES: Readonly<Record<DirectTransportErrorCode, string>> = {
  "invalid-target": "The direct connection target is invalid.",
  "invalid-url": "The direct connection URL is not allowed.",
  "invalid-header": "The direct connection requested a forbidden HTTP header.",
  "body-too-large": "The direct connection payload is too large.",
  "interface-unavailable": "The selected local network interface is unavailable.",
  "tls-handshake": "The direct connection could not establish TLS 1.3.",
  "certificate-mismatch": "The direct connection did not present the paired host's key.",
  timeout: "The direct connection timed out.",
  "network-error": "The direct connection failed.",
  "response-too-large": "The direct connection response is too large.",
  "connection-limit": "Too many direct connections are open.",
  "connection-not-found": "The direct connection is no longer available.",
  "websocket-buffer-full": "The direct WebSocket send buffer is full.",
  "websocket-unavailable": "The direct WebSocket could not be opened.",
};

export class DirectTransportError extends Error {
  readonly code: DirectTransportErrorCode;

  constructor(code: DirectTransportErrorCode) {
    super(PUBLIC_ERROR_MESSAGES[code]);
    this.name = "DirectTransportError";
    this.code = code;
  }
}

export function publicDirectTransportMessage(error: unknown): string {
  return error instanceof DirectTransportError
    ? PUBLIC_ERROR_MESSAGES[error.code]
    : PUBLIC_ERROR_MESSAGES["network-error"];
}

function bareHostname(hostname: string): string {
  return hostname
    .replace(/^\[|\]$/gu, "")
    .replace(/\.$/u, "")
    .toLowerCase();
}

function stripAddressScope(address: string): string {
  const withoutScope = address.replace(/%.*$/u, "");
  return withoutScope.startsWith("::ffff:")
    ? withoutScope.slice("::ffff:".length)
    : withoutScope.toLowerCase();
}

function isIpv6LinkLocal(address: string): boolean {
  const normalized = address.toLowerCase();
  return (
    normalized.startsWith("fe8") ||
    normalized.startsWith("fe9") ||
    normalized.startsWith("fea") ||
    normalized.startsWith("feb")
  );
}

function isPrivateIpv4(address: string): boolean {
  if (!NodeNet.isIPv4(address)) return false;
  const [first, second] = address.split(".").map((part) => Number.parseInt(part, 10));
  return (
    first === 10 ||
    (first === 172 && second !== undefined && second >= 16 && second <= 31) ||
    (first === 192 && second === 168)
  );
}

export interface ValidatedDirectTarget {
  readonly hostname: string;
  /** Host actually dialed over TCP; equals `hostname` when no explicit address was discovered. */
  readonly connectHost: string;
  readonly port: number;
  readonly servername: string | undefined;
  readonly tlsTrust: "pinned-host" | "system-ca";
  readonly hostKeyFingerprint: string | undefined;
  readonly transport: DesktopDirectRouteTransport | undefined;
  readonly serviceInterface: string | undefined;
}

const CONNECT_ADDRESS_PATTERN = /^[A-Za-z0-9_.:%-]{1,253}$/u;
const CONNECT_HOSTNAME_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/u;
const AWDL_INTERFACE_PATTERN = /^awdl\d*$/iu;

function normalizeConnectHost(raw: string): string {
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed.includes("..") ||
    !CONNECT_ADDRESS_PATTERN.test(trimmed) ||
    (NodeNet.isIP(trimmed) === 0 && !CONNECT_HOSTNAME_PATTERN.test(trimmed))
  ) {
    throw new DirectTransportError("invalid-target");
  }
  return trimmed;
}

export function validateDirectTarget(target: DesktopDirectTarget): ValidatedDirectTarget {
  let base: URL;
  try {
    base = new URL(target.httpBaseUrl);
  } catch {
    throw new DirectTransportError("invalid-target");
  }
  if (
    base.protocol !== "https:" ||
    base.username.length > 0 ||
    base.password.length > 0 ||
    base.hash.length > 0
  ) {
    throw new DirectTransportError("invalid-target");
  }
  const tlsTrust =
    target.tlsTrust ?? (target.hostKeyFingerprint === undefined ? "system-ca" : "pinned-host");
  if (
    tlsTrust === "pinned-host" &&
    (target.hostKeyFingerprint === undefined ||
      !HOST_IDENTITY_FINGERPRINT_PATTERN.test(target.hostKeyFingerprint))
  ) {
    throw new DirectTransportError("invalid-target");
  }
  const hostname = bareHostname(base.hostname);
  if (hostname.length === 0) throw new DirectTransportError("invalid-target");
  const username = target.service?.serviceInterface?.trim();
  const serviceInterface = username === undefined || username.length === 0 ? undefined : username;
  const connectAddressRaw = target.service?.connectAddress?.trim();
  const connectHost =
    connectAddressRaw === undefined || connectAddressRaw.length === 0
      ? hostname
      : normalizeConnectHost(connectAddressRaw);
  if (target.transport === "awdl") {
    if (serviceInterface === undefined || !AWDL_INTERFACE_PATTERN.test(serviceInterface)) {
      throw new DirectTransportError("interface-unavailable");
    }
    if (
      connectAddressRaw === undefined ||
      connectAddressRaw.length === 0 ||
      !isIpv6LinkLocal(stripAddressScope(connectHost))
    ) {
      throw new DirectTransportError("invalid-target");
    }
  }
  return {
    hostname,
    connectHost,
    port: base.port.length > 0 ? Number.parseInt(base.port, 10) : 443,
    servername: NodeNet.isIP(hostname) === 0 ? hostname : undefined,
    tlsTrust,
    hostKeyFingerprint: tlsTrust === "pinned-host" ? target.hostKeyFingerprint : undefined,
    transport: target.transport,
    serviceInterface,
  };
}

export function validateDirectUrl(
  target: DesktopDirectTarget,
  requestUrl: string,
  kind: "http" | "websocket",
): { readonly url: URL; readonly target: ValidatedDirectTarget } {
  const validated = validateDirectTarget(target);
  let base: URL;
  let url: URL;
  try {
    base = new URL(target.httpBaseUrl);
    url = new URL(requestUrl);
  } catch {
    throw new DirectTransportError("invalid-url");
  }
  if (
    url.protocol !== (kind === "http" ? "https:" : "wss:") ||
    url.username.length > 0 ||
    url.password.length > 0 ||
    url.hash.length > 0 ||
    url.host !== base.host
  ) {
    throw new DirectTransportError("invalid-url");
  }
  return { url, target: validated };
}

function validateHeader(name: string, value: string): void {
  if (
    !HEADER_NAME_PATTERN.test(name) ||
    /[\0\r\n]/u.test(value) ||
    FORBIDDEN_HEADERS.has(name.toLowerCase()) ||
    name.toLowerCase().startsWith("proxy-") ||
    name.toLowerCase().startsWith("sec-websocket-")
  ) {
    throw new DirectTransportError("invalid-header");
  }
}

export function sanitizeDirectHeaders(
  headers: Readonly<Record<string, string>>,
  kind: "http" | "websocket",
): Record<string, string> {
  const sanitized: Record<string, string> = {};
  for (const [rawName, value] of Object.entries(headers)) {
    const name = rawName.trim();
    if (name.length === 0 || typeof value !== "string") {
      throw new DirectTransportError("invalid-header");
    }
    validateHeader(name, value);
    if (
      kind === "websocket" &&
      (name.toLowerCase() === "origin" || name.toLowerCase() === "authorization")
    ) {
      sanitized[name] = value;
      continue;
    }
    sanitized[name] = value;
  }
  return sanitized;
}

export interface DirectInterfaceBinding {
  readonly name: string;
  readonly localAddress: string;
  readonly addressWithoutScope: string;
  readonly family: "IPv4" | "IPv6";
}

interface InterfaceAddress {
  readonly address: string;
  readonly family: "IPv4" | "IPv6";
  readonly internal: boolean;
}

function preferredInterfaceAddress(
  addresses: ReadonlyArray<InterfaceAddress>,
  input: {
    readonly transport: DesktopDirectRouteTransport | undefined;
    readonly hostname: string;
  },
): InterfaceAddress | undefined {
  const usable = addresses.filter(
    (entry) =>
      !entry.internal &&
      (entry.family === "IPv4" ||
        (!entry.address.toLowerCase().startsWith("ff") && entry.address !== "::1")),
  );
  if (usable.length === 0) return undefined;
  if (input.transport === "awdl") {
    const linkLocal = usable.find(
      (entry) => entry.family === "IPv6" && isIpv6LinkLocal(entry.address),
    );
    if (linkLocal !== undefined) return linkLocal;
    return usable.find((entry) => entry.family === "IPv6");
  }
  const ipVersion = NodeNet.isIP(input.hostname);
  if (ipVersion === 6) {
    return (
      usable.find((entry) => entry.family === "IPv6" && !isIpv6LinkLocal(entry.address)) ??
      usable.find((entry) => entry.family === "IPv6")
    );
  }
  const ipv4 = usable.find((entry) => entry.family === "IPv4" && isPrivateIpv4(entry.address));
  if (ipv4 !== undefined) return ipv4;
  return (
    usable.find((entry) => entry.family === "IPv4") ??
    usable.find((entry) => entry.family === "IPv6" && !isIpv6LinkLocal(entry.address)) ??
    usable.find((entry) => entry.family === "IPv6")
  );
}

export function resolveDirectInterfaceBinding(
  target: ValidatedDirectTarget,
  interfaces: NodeJS.Dict<ReadonlyArray<InterfaceAddress>> = NodeOS.networkInterfaces(),
): DirectInterfaceBinding | undefined {
  if (target.transport === "remote" || target.transport === "tailnet") return undefined;
  const interfaceName = target.serviceInterface;
  if (interfaceName === undefined) {
    if (target.transport === "lan" || target.transport === "usb" || target.transport === "awdl") {
      throw new DirectTransportError("interface-unavailable");
    }
    return undefined;
  }
  if (!INTERFACE_NAME_PATTERN.test(interfaceName)) {
    throw new DirectTransportError("interface-unavailable");
  }
  const entries = interfaces[interfaceName];
  if (entries === undefined || entries.length === 0) {
    throw new DirectTransportError("interface-unavailable");
  }
  const isAwdl = /^awdl\d*$/iu.test(interfaceName);
  if (target.transport === "awdl" && !isAwdl) {
    throw new DirectTransportError("interface-unavailable");
  }
  const connectScope = target.connectHost.includes("%")
    ? target.connectHost.slice(target.connectHost.indexOf("%") + 1)
    : undefined;
  if (connectScope !== undefined && connectScope !== interfaceName) {
    throw new DirectTransportError("interface-unavailable");
  }
  if (target.transport !== "awdl" && (isAwdl || VIRTUAL_INTERFACE_PATTERN.test(interfaceName))) {
    throw new DirectTransportError("interface-unavailable");
  }
  const selected = preferredInterfaceAddress(entries, {
    transport: target.transport,
    hostname: target.hostname,
  });
  if (selected === undefined) throw new DirectTransportError("interface-unavailable");
  const requiresZone =
    selected.family === "IPv6" &&
    isIpv6LinkLocal(selected.address) &&
    !selected.address.includes("%");
  return {
    name: interfaceName,
    localAddress: requiresZone ? `${selected.address}%${interfaceName}` : selected.address,
    addressWithoutScope: stripAddressScope(selected.address),
    family: selected.family,
  };
}

function spkiFingerprint(socket: NodeTls.TLSSocket): string | null {
  try {
    const certificate = socket.getPeerCertificate(true);
    if (certificate.raw === undefined) return null;
    const parsed = new NodeCrypto.X509Certificate(certificate.raw);
    const spki = parsed.publicKey.export({ type: "spki", format: "der" });
    return NodeCrypto.createHash("sha256").update(spki).digest("hex");
  } catch {
    return null;
  }
}

function verifyDirectSocket(socket: NodeTls.TLSSocket, target: ValidatedDirectTarget): void {
  if (socket.getProtocol() !== "TLSv1.3" || socket.alpnProtocol !== "http/1.1") {
    throw new DirectTransportError("tls-handshake");
  }
  if (target.tlsTrust === "system-ca") {
    if (!socket.authorized) throw new DirectTransportError("tls-handshake");
    return;
  }
  const expected = target.hostKeyFingerprint;
  if (expected === undefined || !HOST_IDENTITY_FINGERPRINT_PATTERN.test(expected)) {
    throw new DirectTransportError("invalid-target");
  }
  const actual = spkiFingerprint(socket);
  if (actual === null) throw new DirectTransportError("certificate-mismatch");
  const actualBytes = Buffer.from(actual, "hex");
  const expectedBytes = Buffer.from(expected, "hex");
  if (
    actualBytes.length !== expectedBytes.length ||
    !NodeCrypto.timingSafeEqual(actualBytes, expectedBytes)
  ) {
    throw new DirectTransportError("certificate-mismatch");
  }
}

export function connectDirectTls(
  target: ValidatedDirectTarget,
  binding: DirectInterfaceBinding | undefined,
): Promise<NodeTls.TLSSocket> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const socket = NodeTls.connect({
      host: target.connectHost,
      port: target.port,
      ...(target.servername === undefined ? {} : { servername: target.servername }),
      ...(binding === undefined ? {} : { localAddress: binding.localAddress }),
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
      ALPNProtocols: ["http/1.1"],
      rejectUnauthorized: target.tlsTrust === "system-ca",
    });
    const finish = (error?: DirectTransportError) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      socket.off("error", onError);
      socket.off("close", onClose);
      socket.off("secureConnect", onSecureConnect);
      if (error !== undefined) {
        socket.destroy();
        reject(error);
        return;
      }
      resolve(socket);
    };
    const onError = () => finish(new DirectTransportError("tls-handshake"));
    const onClose = () => finish(new DirectTransportError("tls-handshake"));
    const onSecureConnect = () => {
      try {
        verifyDirectSocket(socket, target);
        if (
          binding !== undefined &&
          socket.localAddress !== undefined &&
          stripAddressScope(socket.localAddress) !== binding.addressWithoutScope
        ) {
          throw new DirectTransportError("interface-unavailable");
        }
        socket.setNoDelay(true);
        finish();
      } catch (error) {
        finish(
          error instanceof DirectTransportError ? error : new DirectTransportError("tls-handshake"),
        );
      }
    };
    const timeout = setTimeout(
      () => finish(new DirectTransportError("timeout")),
      CONNECT_TIMEOUT_MS,
    );
    timeout.unref?.();
    socket.once("error", onError);
    socket.once("close", onClose);
    socket.once("secureConnect", onSecureConnect);
  });
}

class DirectHttpsAgent extends NodeHttps.Agent {
  readonly #socket: NodeTls.TLSSocket;

  constructor(socket: NodeTls.TLSSocket) {
    super({ keepAlive: false, maxSockets: 1 });
    this.#socket = socket;
  }

  override createConnection(): NodeNet.Socket {
    return this.#socket;
  }
}

function responseHeaders(
  headers: Readonly<Record<string, string | ReadonlyArray<string> | undefined>>,
): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    if (typeof value === "string") {
      result[name] = value;
    } else if (Array.isArray(value)) {
      result[name] = value.join(", ");
    }
  }
  return result;
}

export async function sendDirectHttpRequest(
  request: DesktopDirectHttpRequest,
): Promise<DesktopDirectHttpResponse> {
  const { url, target } = validateDirectUrl(request.target, request.url, "http");
  const headers = sanitizeDirectHeaders(request.headers, "http");
  if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/u.test(request.method) || request.method.length === 0) {
    throw new DirectTransportError("invalid-url");
  }
  const body = Buffer.from(request.body);
  if (body.byteLength > MAX_HTTP_BODY_BYTES) {
    throw new DirectTransportError("body-too-large");
  }
  if (body.byteLength > 0 || !["GET", "HEAD"].includes(request.method.toUpperCase())) {
    headers["content-length"] = String(body.byteLength);
  }
  const binding = resolveDirectInterfaceBinding(target);
  const socket = await connectDirectTls(target, binding);

  return new Promise((resolve, reject) => {
    let settled = false;
    let response: NodeHttp.IncomingMessage | undefined;
    const agent = new DirectHttpsAgent(socket);
    const chunks: Array<Buffer> = [];
    let responseBytes = 0;
    const finish = (error?: DirectTransportError) => {
      if (settled) return;
      settled = true;
      agent.destroy();
      socket.destroy();
      if (error !== undefined) {
        reject(error);
        return;
      }
      if (response === undefined) {
        reject(new DirectTransportError("network-error"));
        return;
      }
      resolve({
        status: response.statusCode ?? 0,
        statusText: response.statusMessage ?? "",
        headers: responseHeaders(response.headers),
        body: new Uint8Array(Buffer.concat(chunks)),
        url: url.href,
      });
    };
    const onResponse = (incoming: NodeHttp.IncomingMessage) => {
      response = incoming;
      incoming.on("data", (chunk: Buffer | string) => {
        if (settled) return;
        const bytes = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
        responseBytes += bytes.byteLength;
        if (responseBytes > MAX_HTTP_BODY_BYTES) {
          finish(new DirectTransportError("response-too-large"));
          return;
        }
        chunks.push(bytes);
      });
      incoming.once("aborted", () => finish(new DirectTransportError("network-error")));
      incoming.once("error", () => finish(new DirectTransportError("network-error")));
      incoming.once("end", () => finish());
    };
    const outgoing = NodeHttps.request(
      {
        host: target.hostname,
        port: target.port,
        path: `${url.pathname}${url.search}`,
        method: request.method,
        headers,
        agent,
      },
      onResponse,
    );
    outgoing.setTimeout(HTTP_IDLE_TIMEOUT_MS, () => {
      outgoing.destroy();
      finish(new DirectTransportError("timeout"));
    });
    outgoing.once("error", () => finish(new DirectTransportError("network-error")));
    outgoing.end(body);
  });
}

type WebSocketOutbound = {
  readonly data: string | Uint8Array<ArrayBuffer>;
  readonly bytes: number;
};

interface ManagedWebSocket {
  readonly connectionId: string;
  readonly ownerWebContentsId: number;
  readonly clientId: string;
  readonly emit: (event: DesktopDirectWebSocketIpcEvent) => void;
  readonly pending: Array<WebSocketOutbound>;
  pendingBytes: number;
  socket: WebSocket | undefined;
  tlsSocket: NodeTls.TLSSocket | undefined;
  agent: DirectHttpsAgent | undefined;
  opened: boolean;
  closed: boolean;
  cleared: boolean;
}

export interface DirectTransportOwner {
  readonly ownerWebContentsId: number;
  readonly clientId: string;
}

export interface DirectTransportBridgeService {
  readonly sendHttp: (request: DesktopDirectHttpRequest) => Promise<DesktopDirectHttpResponse>;
  readonly openWebSocket: (
    owner: DirectTransportOwner,
    input: DesktopDirectWebSocketOpenIpcInput,
    emit: (event: DesktopDirectWebSocketIpcEvent) => void,
  ) => string;
  readonly sendWebSocket: (
    owner: DirectTransportOwner,
    input: DesktopDirectWebSocketSendIpcInput,
  ) => void;
  readonly closeWebSocket: (
    owner: DirectTransportOwner,
    input: { readonly clientId: string; readonly connectionId: string },
  ) => void;
  readonly clearOwner: (webContentsId: number) => void;
  readonly dispose: () => void;
}

function messageBytes(data: DesktopDirectWebSocketData): number {
  return typeof data === "string" ? Buffer.byteLength(data, "utf8") : data.byteLength;
}

function copyMessage(data: DesktopDirectWebSocketData): string | Uint8Array<ArrayBuffer> {
  if (typeof data === "string") return data;
  return new Uint8Array(data);
}

function rawMessageBuffer(data: WebSocket.RawData): Buffer {
  if (Buffer.isBuffer(data)) return data;
  if (data instanceof ArrayBuffer) return Buffer.from(data);
  if (Array.isArray(data)) return Buffer.concat(data);
  return Buffer.from(data);
}

function rawMessage(data: WebSocket.RawData, isBinary: boolean): string | Uint8Array<ArrayBuffer> {
  const buffer = rawMessageBuffer(data);
  if (!isBinary) return buffer.toString("utf8");
  const copy = new Uint8Array(buffer.byteLength);
  copy.set(buffer);
  return copy;
}

export class DirectTransportManager implements DirectTransportBridgeService {
  readonly #connections = new Map<string, ManagedWebSocket>();

  sendHttp(request: DesktopDirectHttpRequest): Promise<DesktopDirectHttpResponse> {
    return sendDirectHttpRequest(request);
  }

  openWebSocket(
    owner: DirectTransportOwner,
    input: DesktopDirectWebSocketOpenIpcInput,
    emit: (event: DesktopDirectWebSocketIpcEvent) => void,
  ): string {
    if (this.#connections.size >= MAX_CONNECTIONS) {
      throw new DirectTransportError("connection-limit");
    }
    let ownerConnections = 0;
    for (const connection of this.#connections.values()) {
      if (connection.ownerWebContentsId === owner.ownerWebContentsId) ownerConnections += 1;
    }
    if (ownerConnections >= MAX_CONNECTIONS_PER_OWNER) {
      throw new DirectTransportError("connection-limit");
    }
    const connectionId = NodeCrypto.randomUUID();
    const connection: ManagedWebSocket = {
      connectionId,
      ownerWebContentsId: owner.ownerWebContentsId,
      clientId: owner.clientId,
      emit,
      pending: [],
      pendingBytes: 0,
      socket: undefined,
      tlsSocket: undefined,
      agent: undefined,
      opened: false,
      closed: false,
      cleared: false,
    };
    this.#connections.set(connectionId, connection);
    void this.#connectWebSocket(connection, input);
    return connectionId;
  }

  sendWebSocket(owner: DirectTransportOwner, input: DesktopDirectWebSocketSendIpcInput): void {
    const connection = this.#ownedConnection(owner, input.clientId, input.connectionId);
    if (connection.closed) throw new DirectTransportError("connection-not-found");
    const bytes = messageBytes(input.data);
    if (bytes > MAX_WS_MESSAGE_BYTES) {
      this.#failConnection(connection, new DirectTransportError("body-too-large"));
      return;
    }
    const data = copyMessage(input.data);
    if (
      !connection.opened ||
      connection.socket === undefined ||
      connection.socket.readyState === WebSocket.CONNECTING
    ) {
      if (
        connection.pending.length >= MAX_PENDING_WS_MESSAGES ||
        connection.pendingBytes + bytes > MAX_PENDING_WS_BYTES
      ) {
        this.#failConnection(connection, new DirectTransportError("websocket-buffer-full"));
        return;
      }
      connection.pending.push({ data, bytes });
      connection.pendingBytes += bytes;
      return;
    }
    this.#sendWebSocketNow(connection, { data, bytes });
  }

  closeWebSocket(
    owner: DirectTransportOwner,
    input: { readonly clientId: string; readonly connectionId: string },
  ): void {
    const connection = this.#ownedConnection(owner, input.clientId, input.connectionId);
    this.#closeConnection(connection, true);
  }

  clearOwner(webContentsId: number): void {
    for (const connection of this.#connections.values()) {
      if (connection.ownerWebContentsId !== webContentsId) continue;
      connection.cleared = true;
      this.#closeConnection(connection, false);
    }
  }

  dispose(): void {
    for (const connection of this.#connections.values()) {
      connection.cleared = true;
      this.#closeConnection(connection, false);
    }
    this.#connections.clear();
  }

  #ownedConnection(
    owner: DirectTransportOwner,
    clientId: string,
    connectionId: string,
  ): ManagedWebSocket {
    const connection = this.#connections.get(connectionId);
    if (
      connection === undefined ||
      connection.closed ||
      connection.ownerWebContentsId !== owner.ownerWebContentsId ||
      connection.clientId !== clientId ||
      connection.clientId !== owner.clientId
    ) {
      throw new DirectTransportError("connection-not-found");
    }
    return connection;
  }

  async #connectWebSocket(
    connection: ManagedWebSocket,
    input: DesktopDirectWebSocketOpenIpcInput,
  ): Promise<void> {
    try {
      const { url, target } = validateDirectUrl(input.target, input.url, "websocket");
      const headers = sanitizeDirectHeaders(input.headers, "websocket");
      const binding = resolveDirectInterfaceBinding(target);
      const tlsSocket = await connectDirectTls(target, binding);
      if (connection.closed || connection.cleared) {
        tlsSocket.destroy();
        return;
      }
      connection.tlsSocket = tlsSocket;
      const agent = new DirectHttpsAgent(tlsSocket);
      connection.agent = agent;
      const socket = new WebSocket(url.href, {
        headers,
        agent,
        perMessageDeflate: false,
        followRedirects: false,
        handshakeTimeout: WS_HANDSHAKE_TIMEOUT_MS,
        maxPayload: MAX_WS_MESSAGE_BYTES,
      });
      connection.socket = socket;
      socket.once("open", () => {
        if (connection.closed || connection.cleared) {
          this.#closeConnection(connection, false);
          return;
        }
        connection.opened = true;
        this.#emit(connection, {
          type: "open",
          connectionId: connection.connectionId,
          clientId: connection.clientId,
        });
        for (const message of connection.pending.splice(0)) {
          this.#sendWebSocketNow(connection, message);
        }
        connection.pendingBytes = 0;
      });
      socket.on("message", (data, isBinary) => {
        if (connection.closed || connection.cleared) return;
        const message = rawMessage(data, isBinary);
        this.#emit(connection, {
          type: "message",
          connectionId: connection.connectionId,
          clientId: connection.clientId,
          data: message,
        });
      });
      socket.on("error", () => {
        if (connection.closed || connection.cleared) return;
        this.#finishConnection(connection, new DirectTransportError("websocket-unavailable"));
      });
      socket.once("close", () => {
        if (connection.closed || connection.cleared) return;
        this.#finishClosedConnection(connection);
      });
    } catch (error) {
      if (connection.closed || connection.cleared) return;
      this.#failConnection(
        connection,
        error instanceof DirectTransportError
          ? error
          : new DirectTransportError("websocket-unavailable"),
      );
    }
  }

  #sendWebSocketNow(connection: ManagedWebSocket, message: WebSocketOutbound): void {
    const socket = connection.socket;
    if (connection.closed || connection.cleared || socket === undefined) return;
    if (socket.readyState !== WebSocket.OPEN) {
      connection.pending.push(message);
      connection.pendingBytes += message.bytes;
      return;
    }
    const binary = typeof message.data !== "string";
    socket.send(message.data, { binary }, (error) => {
      if (error == null || connection.closed || connection.cleared) return;
      this.#failConnection(connection, new DirectTransportError("network-error"));
    });
  }

  #emit(connection: ManagedWebSocket, event: DesktopDirectWebSocketIpcEvent): void {
    if (connection.cleared) return;
    try {
      connection.emit(event);
    } catch {
      // The owning document may have been destroyed between lifecycle cleanup and this event.
    }
  }

  #destroyResources(connection: ManagedWebSocket): void {
    connection.pending.length = 0;
    connection.pendingBytes = 0;
    const socket = connection.socket;
    connection.socket = undefined;
    if (socket !== undefined) {
      socket.removeAllListeners();
      socket.on("error", () => {});
      socket.terminate();
    }
    connection.agent?.destroy();
    connection.agent = undefined;
    connection.tlsSocket?.destroy();
    connection.tlsSocket = undefined;
  }

  #removeConnection(connection: ManagedWebSocket): void {
    connection.closed = true;
    this.#connections.delete(connection.connectionId);
  }

  #finishClosedConnection(connection: ManagedWebSocket): void {
    if (connection.closed) return;
    this.#removeConnection(connection);
    this.#destroyResources(connection);
    this.#emit(connection, {
      type: "close",
      connectionId: connection.connectionId,
      clientId: connection.clientId,
    });
  }

  #finishConnection(connection: ManagedWebSocket, error: DirectTransportError): void {
    if (connection.closed) return;
    this.#removeConnection(connection);
    this.#destroyResources(connection);
    this.#emit(connection, {
      type: "error",
      connectionId: connection.connectionId,
      clientId: connection.clientId,
      message: publicDirectTransportMessage(error),
    });
    this.#emit(connection, {
      type: "close",
      connectionId: connection.connectionId,
      clientId: connection.clientId,
    });
  }

  #failConnection(connection: ManagedWebSocket, error: DirectTransportError): void {
    if (connection.closed) return;
    this.#finishConnection(connection, error);
  }

  #closeConnection(connection: ManagedWebSocket, notify: boolean): void {
    if (connection.closed) return;
    const socket = connection.socket;
    connection.closed = true;
    this.#connections.delete(connection.connectionId);
    if (socket !== undefined && socket.readyState < WebSocket.CLOSING) {
      socket.close(1000);
    }
    connection.agent?.destroy();
    connection.agent = undefined;
    connection.pending.length = 0;
    connection.pendingBytes = 0;
    if (socket !== undefined) {
      socket.removeAllListeners();
      socket.on("error", () => {});
      if (socket.readyState !== WebSocket.CLOSED) socket.terminate();
    }
    connection.tlsSocket?.destroy();
    connection.tlsSocket = undefined;
    if (notify) {
      try {
        connection.emit({
          type: "close",
          connectionId: connection.connectionId,
          clientId: connection.clientId,
        });
      } catch {
        // The renderer owns the close request; a failed reply has nothing left to clean up.
      }
    }
  }
}

export class DirectTransportBridge extends Context.Service<
  DirectTransportBridge,
  DirectTransportBridgeService
>()("@t3tools/desktop/direct/DirectTransportBridge") {}

export const layer = Layer.effect(
  DirectTransportBridge,
  Effect.acquireRelease(
    Effect.sync(() => {
      const manager = new DirectTransportManager();
      return DirectTransportBridge.of(manager);
    }),
    (bridge) => Effect.sync(() => bridge.dispose()),
  ),
);
