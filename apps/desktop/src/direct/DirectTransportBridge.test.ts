// oxlint-disable effecttsgo/node-builtin-import -- These tests exercise Node TLS, HTTP and interface binding directly.
import type * as NodeHttp from "node:http";
import * as NodeHttps from "node:https";
import type * as NodeTls from "node:tls";

import type { DesktopDirectTarget, DesktopDirectWebSocketIpcEvent } from "@t3tools/contracts/ipc";
import { describe, expect, it, vi } from "vite-plus/test";
import { WebSocketServer } from "ws";

import {
  DirectTransportError,
  DirectTransportManager,
  connectDirectTls,
  resolveDirectInterfaceBinding,
  sanitizeDirectHeaders,
  sendDirectHttpRequest,
  validateDirectTarget,
  validateDirectUrl,
} from "./DirectTransportBridge.ts";

const TEST_PRIVATE_KEY = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg+TN2AJoHboK1Gz1R
ZSxrb4Z+PMgKrIloioLSKyent22hRANCAAR0MB/O/9UM3zYuW5EhwySjbNZ7DWyL
Wuvl6HW7QAiyYwYpkpSacPUM2v+0kEfH1ltN9wLuwvtHBJ+4jS1Kty0B
-----END PRIVATE KEY-----
`;
const TEST_CERTIFICATE = `-----BEGIN CERTIFICATE-----
MIIBeTCCAR6gAwIBAgIUcxtsCX0xird/TufA2hI5DMpjqqQwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIyOTAwNTgxOFoXDTM2MTIyNjAw
NTgxOFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEdDAfzv/VDN82LluRIcMko2zWew1si1rr5eh1u0AIsmMGKZKUmnD1DNr/
tJBHx9ZbTfcC7sL7RwSfuI0tSrctAaNOMEwwHQYDVR0OBBYEFIs3JtB0s6upftXK
ICye7xYMj+hBMA8GA1UdEwEB/wQFMAMBAf8wGgYDVR0RBBMwEYIJbG9jYWxob3N0
hwR/AAABMAoGCCqGSM49BAMCA0kAMEYCIQDr8xNOIpzShrOrFCa1ra2ylrib5kF7
0HfQaB4H/tTUjQIhAIssmssJc6MVjtuqipbbDMjarowVqa1FE87US4xT9d9c
-----END CERTIFICATE-----
`;
const TEST_FINGERPRINT = "305c06906d1c69dfc6da7d664832ae9ce07072b44be8b2dbbea1cd7c084de3eb";

function pinnedTarget(overrides: Partial<DesktopDirectTarget> = {}): DesktopDirectTarget {
  return {
    httpBaseUrl: "https://studio-mac.local:7455/",
    hostKeyFingerprint: TEST_FINGERPRINT,
    tlsTrust: "pinned-host",
    transport: "lan",
    ...overrides,
  };
}

function errorCode(run: () => unknown): string | undefined {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(DirectTransportError);
    return (error as DirectTransportError).code;
  }
  throw new Error("Expected DirectTransportError");
}

async function startHttpsServer(
  listener?: NodeHttp.RequestListener,
): Promise<{ readonly server: NodeHttps.Server; readonly port: number }> {
  const server = NodeHttps.createServer(
    {
      key: TEST_PRIVATE_KEY,
      cert: TEST_CERTIFICATE,
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
      ALPNProtocols: ["http/1.1"],
    },
    listener,
  );
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  if (address === null || typeof address === "string") {
    server.close();
    throw new Error("Expected a TCP HTTPS server address");
  }
  return { server, port: address.port };
}

async function closeServer(server: NodeHttps.Server): Promise<void> {
  server.closeAllConnections();
  await new Promise<void>((resolve) => server.close(() => resolve()));
}

describe("direct target and request validation", () => {
  it("keeps the advertised hostname separate from the dialed address", () => {
    const validated = validateDirectTarget(
      pinnedTarget({
        transport: "usb",
        service: { serviceInterface: "en5", connectAddress: "169.254.35.2" },
      }),
    );
    expect(validated).toEqual({
      hostname: "studio-mac.local",
      connectHost: "169.254.35.2",
      port: 7455,
      servername: "studio-mac.local",
      tlsTrust: "pinned-host",
      hostKeyFingerprint: TEST_FINGERPRINT,
      transport: "usb",
      serviceInterface: "en5",
    });
  });

  it("uses TLS 1.3 certificate pinning only when a valid fingerprint is present", () => {
    const { tlsTrust: _tlsTrust, ...withoutTrust } = pinnedTarget();
    expect(validateDirectTarget(withoutTrust).tlsTrust).toBe("pinned-host");
    const { hostKeyFingerprint: _hostKeyFingerprint, ...withoutFingerprint } = pinnedTarget({
      tlsTrust: "system-ca",
      transport: "remote",
    });
    const systemCa = validateDirectTarget(withoutFingerprint);
    expect(systemCa).toMatchObject({ tlsTrust: "system-ca", hostKeyFingerprint: undefined });
    expect(errorCode(() => validateDirectTarget(pinnedTarget({ hostKeyFingerprint: "bad" })))).toBe(
      "invalid-target",
    );
    expect(
      errorCode(() =>
        validateDirectTarget({
          httpBaseUrl: "https://studio-mac.local:7455/",
          tlsTrust: "pinned-host",
        }),
      ),
    ).toBe("invalid-target");
    expect(
      errorCode(() =>
        validateDirectTarget(pinnedTarget({ httpBaseUrl: "http://mac.local:7455/" })),
      ),
    ).toBe("invalid-target");
  });

  it("fails closed for AWDL targets without an awdl interface and link-local IPv6 address", () => {
    expect(
      validateDirectTarget(
        pinnedTarget({
          transport: "awdl",
          service: { serviceInterface: "awdl0", connectAddress: "fe80::1%awdl0" },
        }),
      ),
    ).toMatchObject({
      hostname: "studio-mac.local",
      connectHost: "fe80::1%awdl0",
      transport: "awdl",
      serviceInterface: "awdl0",
    });
    expect(
      errorCode(() =>
        validateDirectTarget(
          pinnedTarget({
            transport: "awdl",
            service: { serviceInterface: "en0", connectAddress: "fe80::1%awdl0" },
          }),
        ),
      ),
    ).toBe("interface-unavailable");
    expect(
      errorCode(() =>
        validateDirectTarget(
          pinnedTarget({
            transport: "awdl",
            service: { serviceInterface: "awdl0", connectAddress: "2001:db8::1" },
          }),
        ),
      ),
    ).toBe("invalid-target");
    expect(
      errorCode(() =>
        validateDirectTarget(
          pinnedTarget({
            transport: "awdl",
            service: { serviceInterface: "awdl0" },
          }),
        ),
      ),
    ).toBe("invalid-target");
  });

  it("only allows request URLs on the same origin and expected scheme", () => {
    const target = pinnedTarget({
      service: { serviceInterface: "en0", connectAddress: "10.0.0.42" },
    });
    expect(
      validateDirectUrl(target, "https://studio-mac.local:7455/api?q=1", "http").url.pathname,
    ).toBe("/api");
    expect(
      validateDirectUrl(target, "wss://studio-mac.local:7455/socket", "websocket").url.href,
    ).toBe("wss://studio-mac.local:7455/socket");
    expect(
      errorCode(() => validateDirectUrl(target, "wss://studio-mac.local:7455/socket", "http")),
    ).toBe("invalid-url");
    expect(
      errorCode(() => validateDirectUrl(target, "https://studio-mac.local:7456/api", "http")),
    ).toBe("invalid-url");
    expect(
      errorCode(() => validateDirectUrl(target, "https://user@studio-mac.local:7455/api", "http")),
    ).toBe("invalid-url");
  });

  it("strips header names and rejects hop-by-hop or injected headers", () => {
    expect(
      sanitizeDirectHeaders(
        {
          " X-Test ": "1",
          Authorization: "Bearer token",
          Origin: "https://studio-mac.local:7455",
        },
        "websocket",
      ),
    ).toEqual({
      "X-Test": "1",
      Authorization: "Bearer token",
      Origin: "https://studio-mac.local:7455",
    });
    for (const headers of [
      { Host: "evil.test" },
      { Connection: "keep-alive" },
      { "Proxy-Authorization": "secret" },
      { "Sec-WebSocket-Protocol": "chat" },
      { "Bad Header": "value" },
      { "X-Test": "value\r\nInjected: yes" },
    ]) {
      expect(errorCode(() => sanitizeDirectHeaders(headers, "http"))).toBe("invalid-header");
    }
  });
});

describe("direct interface binding", () => {
  it("binds LAN and USB routes to the requested interface", () => {
    const lan = validateDirectTarget(
      pinnedTarget({
        service: { serviceInterface: "en0", connectAddress: "10.0.0.42" },
      }),
    );
    expect(
      resolveDirectInterfaceBinding(lan, {
        en0: [
          { address: "fe80::1", family: "IPv6", internal: false },
          { address: "10.0.0.50", family: "IPv4", internal: false },
        ],
      }),
    ).toEqual({
      name: "en0",
      localAddress: "10.0.0.50",
      addressWithoutScope: "10.0.0.50",
      family: "IPv4",
    });
    const usb = validateDirectTarget(
      pinnedTarget({
        transport: "usb",
        service: { serviceInterface: "en5", connectAddress: "169.254.35.2" },
      }),
    );
    expect(
      resolveDirectInterfaceBinding(usb, {
        en5: [{ address: "169.254.35.1", family: "IPv4", internal: false }],
      }),
    ).toMatchObject({ name: "en5", localAddress: "169.254.35.1" });
  });

  it("requires AWDL scope and interface to agree and never binds virtual routes", () => {
    const awdl = validateDirectTarget(
      pinnedTarget({
        transport: "awdl",
        service: { serviceInterface: "awdl0", connectAddress: "FE80::1%awdl0" },
      }),
    );
    expect(
      resolveDirectInterfaceBinding(awdl, {
        awdl0: [{ address: "fe80::abcd", family: "IPv6", internal: false }],
      }),
    ).toEqual({
      name: "awdl0",
      localAddress: "fe80::abcd%awdl0",
      addressWithoutScope: "fe80::abcd",
      family: "IPv6",
    });
    const mismatched = validateDirectTarget(
      pinnedTarget({
        transport: "awdl",
        service: { serviceInterface: "awdl1", connectAddress: "FE80::1%awdl0" },
      }),
    );
    expect(
      errorCode(() =>
        resolveDirectInterfaceBinding(mismatched, {
          awdl1: [{ address: "fe80::abcd", family: "IPv6", internal: false }],
        }),
      ),
    ).toBe("interface-unavailable");
    const wan = validateDirectTarget(
      pinnedTarget({ service: { serviceInterface: "awdl0", connectAddress: "10.0.0.42" } }),
    );
    expect(
      errorCode(() =>
        resolveDirectInterfaceBinding(wan, {
          awdl0: [{ address: "fe80::abcd", family: "IPv6", internal: false }],
        }),
      ),
    ).toBe("interface-unavailable");
    const remote = validateDirectTarget(pinnedTarget({ transport: "remote" }));
    expect(resolveDirectInterfaceBinding(remote, {})).toBeUndefined();
  });
});

describe("direct TLS and HTTP transport", () => {
  it("connects with TLS 1.3 and sends an HTTP request through the pinned socket", async () => {
    let receivedBody = "";
    const { server, port } = await startHttpsServer((request, response) => {
      const chunks: Array<Buffer> = [];
      request.on("data", (chunk: Buffer) => chunks.push(chunk));
      request.on("end", () => {
        receivedBody = Buffer.concat(chunks).toString("utf8");
        response.writeHead(201, { "content-type": "text/plain", "x-server": "t3-test" });
        response.end("pong");
      });
    });
    try {
      const target = pinnedTarget({
        httpBaseUrl: `https://localhost:${port}/`,
        tlsTrust: "pinned-host",
        transport: "remote",
      });
      const validated = validateDirectTarget(target);
      const socket: NodeTls.TLSSocket = await connectDirectTls(validated, undefined);
      expect(socket.getProtocol()).toBe("TLSv1.3");
      expect(socket.alpnProtocol).toBe("http/1.1");
      socket.destroy();

      const response = await sendDirectHttpRequest({
        url: `https://localhost:${port}/api?q=1`,
        method: "POST",
        headers: { "x-request": "direct" },
        body: new TextEncoder().encode("hello"),
        target,
      });
      expect(receivedBody).toBe("hello");
      expect(response).toMatchObject({
        status: 201,
        statusText: "Created",
        headers: { "x-server": "t3-test" },
        url: `https://localhost:${port}/api?q=1`,
      });
      expect(new TextDecoder().decode(response.body)).toBe("pong");
    } finally {
      await closeServer(server);
    }
  });

  it("rejects a mismatched host key, an untrusted system CA certificate and forbidden headers", async () => {
    const { server, port } = await startHttpsServer((_request, response) => {
      response.writeHead(200);
      response.end("ok");
    });
    try {
      const wrongKey = pinnedTarget({
        httpBaseUrl: `https://localhost:${port}/`,
        hostKeyFingerprint: "0".repeat(64),
        transport: "remote",
      });
      await expect(
        connectDirectTls(validateDirectTarget(wrongKey), undefined),
      ).rejects.toMatchObject({ code: "certificate-mismatch" });
      const { hostKeyFingerprint: _unusedFingerprint, ...withoutFingerprint } = pinnedTarget({
        httpBaseUrl: `https://localhost:${port}/`,
        tlsTrust: "system-ca",
        transport: "remote",
      });
      const systemCa = withoutFingerprint;
      await expect(
        connectDirectTls(validateDirectTarget(systemCa), undefined),
      ).rejects.toMatchObject({ code: "tls-handshake" });
      await expect(
        sendDirectHttpRequest({
          url: `https://localhost:${port}/`,
          method: "GET",
          headers: { Host: "evil.test" },
          body: new Uint8Array(0),
          target: pinnedTarget({
            httpBaseUrl: `https://localhost:${port}/`,
            transport: "remote",
          }),
        }),
      ).rejects.toMatchObject({ code: "invalid-header" });
    } finally {
      await closeServer(server);
    }
  });
});

describe("direct WebSocket manager", () => {
  it("reports invalid targets asynchronously and removes the failed connection", async () => {
    const manager = new DirectTransportManager();
    const events: Array<DesktopDirectWebSocketIpcEvent> = [];
    const owner = { ownerWebContentsId: 7, clientId: "client-7" };
    const connectionId = manager.openWebSocket(
      owner,
      {
        clientId: owner.clientId,
        url: "wss://studio-mac.local:7455/socket",
        headers: {},
        target: pinnedTarget({ hostKeyFingerprint: "bad" }),
      },
      (event) => events.push(event),
    );
    await vi.waitFor(() => expect(events.some((event) => event.type === "close")).toBe(true), {
      timeout: 5_000,
    });
    expect(events.map((event) => event.type)).toEqual(["error", "close"]);
    expect(
      errorCode(() =>
        manager.sendWebSocket(owner, {
          clientId: owner.clientId,
          connectionId,
          data: "late",
        }),
      ),
    ).toBe("connection-not-found");
    manager.dispose();
  });

  it("opens a TLS WebSocket, sends data and clears all connections for an owner", async () => {
    const { server, port } = await startHttpsServer();
    const webSockets = new WebSocketServer({ server });
    const received: Array<string> = [];
    webSockets.on("connection", (socket) => {
      socket.on("message", (data) => received.push(data.toString()));
    });
    const manager = new DirectTransportManager();
    const owner = { ownerWebContentsId: 11, clientId: "client-11" };
    const events: Array<DesktopDirectWebSocketIpcEvent> = [];
    try {
      const connectionId = manager.openWebSocket(
        owner,
        {
          clientId: owner.clientId,
          url: `wss://localhost:${port}/socket`,
          headers: { "x-socket": "test" },
          target: pinnedTarget({
            httpBaseUrl: `https://localhost:${port}/`,
            transport: "remote",
          }),
        },
        (event) => events.push(event),
      );
      await vi.waitFor(
        () => {
          if (events.some((event) => event.type === "error")) {
            throw new Error("WebSocket failed to open");
          }
          expect(events.some((event) => event.type === "open")).toBe(true);
        },
        { timeout: 5_000 },
      );
      manager.sendWebSocket(owner, {
        clientId: owner.clientId,
        connectionId,
        data: "ping",
      });
      await vi.waitFor(() => expect(received).toContain("ping"), { timeout: 5_000 });
      expect(events.map((event) => event.type)).toEqual(["open"]);
      manager.clearOwner(owner.ownerWebContentsId);
      expect(events.some((event) => event.type === "close")).toBe(false);
      expect(
        errorCode(() =>
          manager.sendWebSocket(owner, {
            clientId: owner.clientId,
            connectionId,
            data: "after-clear",
          }),
        ),
      ).toBe("connection-not-found");
    } finally {
      manager.dispose();
      webSockets.close();
      await closeServer(server);
    }
  });
});
