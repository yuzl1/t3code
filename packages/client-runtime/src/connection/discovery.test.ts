import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { HostIdentityFingerprint } from "@t3tools/contracts/hostProof";
import { describe, expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";

import type { ConnectionCatalogEntry } from "./catalog.ts";
import {
  makeDiscoveryCoordinator,
  parseDiscoveredEnvironmentService,
  type DiscoveredEnvironmentService,
  type DiscoveryVerification,
} from "./discovery.ts";
import { BearerConnectionProfile } from "./catalog.ts";
import { BearerConnectionTarget } from "./model.ts";
import type { VerifiedDiscoveredEndpoint } from "./routes.ts";

const ENVIRONMENT_ID = "environment-1" as EnvironmentId;
const HOST_KEY = "a".repeat(64) as HostIdentityFingerprint;
const OTHER_HOST_KEY = "b".repeat(64) as HostIdentityFingerprint;

function entry(hostKeyFingerprint?: string): ConnectionCatalogEntry {
  const profile = new BearerConnectionProfile({
    connectionId: "paired",
    environmentId: ENVIRONMENT_ID,
    label: "Paired Mac",
    httpBaseUrl: "https://paired.example.test/",
    wsBaseUrl: "wss://paired.example.test/",
    ...(hostKeyFingerprint === undefined ? {} : { hostKeyFingerprint }),
  });
  return {
    target: new BearerConnectionTarget({
      environmentId: ENVIRONMENT_ID,
      label: "Paired Mac",
      connectionId: "paired",
    }),
    profile: Option.some(profile),
    enabled: true,
  };
}

function service(overrides: Partial<DiscoveredEnvironmentService> = {}) {
  return {
    name: "T3 Code (Mac)",
    environmentId: ENVIRONMENT_ID,
    host: "192.168.1.20",
    port: 7455,
    hostKeyFingerprint: HOST_KEY,
    transport: "lan",
    httpBaseUrl: "https://192.168.1.20:7455/",
    tlsTrust: "pinned-host",
    serviceType: "_t3code._tcp",
    serviceDomain: "local.",
    ...overrides,
  } satisfies DiscoveredEnvironmentService;
}

describe("discovered environment services", () => {
  it("validates Bonjour TXT metadata and builds a TLS endpoint", () => {
    expect(
      parseDiscoveredEnvironmentService({
        name: "T3 Code (Mac)",
        serviceType: "_t3code._tcp.",
        host: "mac.local",
        port: 7455,
        transport: "lan",
        txt: { v: "1", env: ENVIRONMENT_ID, hk: HOST_KEY, tls: "1" },
      }),
    ).toEqual(service({ host: "mac.local", httpBaseUrl: "https://mac.local:7455/" }));
  });

  it("rejects wrong service types, protocol versions, and untrusted host shapes", () => {
    const raw = {
      name: "T3 Code",
      serviceType: "_t3code._tcp",
      host: "mac.local",
      port: 7455,
      transport: "lan",
      txt: { v: "1", env: ENVIRONMENT_ID, hk: HOST_KEY, tls: "1" },
    };
    expect(parseDiscoveredEnvironmentService({ ...raw, serviceType: "_http._tcp" })).toBeNull();
    expect(parseDiscoveredEnvironmentService({ ...raw, txt: { ...raw.txt, v: "2" } })).toBeNull();
    expect(parseDiscoveredEnvironmentService({ ...raw, host: "127.0.0.1" })).toBeNull();
    expect(parseDiscoveredEnvironmentService({ ...raw, port: 0 })).toBeNull();
  });

  it("keeps the advertised hostname separate from the validated connect address", () => {
    const parsed = parseDiscoveredEnvironmentService({
      name: "T3 Code (Studio Mac)",
      serviceType: "_t3code._tcp",
      serviceDomain: "local.",
      host: "studio-mac.local",
      port: 7455,
      transport: "awdl",
      serviceInterface: "awdl0",
      connectAddress: "FE80::1%awdl0",
      txt: { v: "1", env: ENVIRONMENT_ID, hk: HOST_KEY, tls: "1" },
    });
    expect(parsed).toMatchObject({
      host: "studio-mac.local",
      httpBaseUrl: "https://studio-mac.local:7455/",
      transport: "awdl",
      serviceInterface: "awdl0",
      connectAddress: "fe80::1%awdl0",
      tlsTrust: "pinned-host",
    });
  });

  it("rejects AWDL routes whose scoped interface or address class is inconsistent", () => {
    const raw = {
      name: "T3 Code",
      serviceType: "_t3code._tcp",
      host: "studio-mac.local",
      port: 7455,
      transport: "awdl",
      serviceInterface: "awdl0",
      connectAddress: "fe80::1%awdl0",
      txt: { v: "1", env: ENVIRONMENT_ID, hk: HOST_KEY, tls: "1" },
    };
    expect(parseDiscoveredEnvironmentService(raw)).not.toBeNull();
    expect(parseDiscoveredEnvironmentService({ ...raw, serviceInterface: "en0" })).toBeNull();
    expect(
      parseDiscoveredEnvironmentService({ ...raw, connectAddress: "2001:db8::1%awdl0" }),
    ).toBeNull();
    expect(
      parseDiscoveredEnvironmentService({ ...raw, connectAddress: "fe80::1%awdl1" }),
    ).toBeNull();
    expect(parseDiscoveredEnvironmentService({ ...raw, connectAddress: "fe80::1" })).toBeNull();
    expect(parseDiscoveredEnvironmentService({ ...raw, connectAddress: "bad host" })).toBeNull();
    expect(
      parseDiscoveredEnvironmentService({ ...raw, serviceInterface: "bad interface" }),
    ).toBeNull();
  });
});

describe("discovery coordinator", () => {
  it.effect("ignores unknown, unpinned, and mismatched environments without applying routes", () =>
    Effect.gen(function* () {
      const applied: Array<unknown> = [];
      let verified = 0;
      const make = (saved: ConnectionCatalogEntry | undefined) =>
        makeDiscoveryCoordinator({
          getEntry: () => Effect.succeed(saved),
          verify: () =>
            Effect.sync(() => {
              verified += 1;
              return { ok: true };
            }),
          apply: (input) =>
            Effect.sync(() => {
              applied.push(input);
              return Option.none();
            }),
        });

      expect(yield* (yield* make(undefined)).observe([service()])).toMatchObject([
        { status: "ignored", reason: "unknown-environment" },
      ]);
      expect(yield* (yield* make(entry())).observe([service()])).toMatchObject([
        { status: "ignored", reason: "unpinned-environment" },
      ]);
      expect(yield* (yield* make(entry(OTHER_HOST_KEY))).observe([service()])).toMatchObject([
        { status: "ignored", reason: "fingerprint-mismatch" },
      ]);
      expect(verified).toBe(0);
      expect(applied).toHaveLength(0);
    }),
  );

  it.effect("rejects a failed host proof and leaves saved routes alone", () =>
    Effect.gen(function* () {
      const applied: Array<unknown> = [];
      const coordinator = yield* makeDiscoveryCoordinator({
        getEntry: () => Effect.succeed(entry(HOST_KEY)),
        verify: () => Effect.succeed({ ok: false, reason: "host-proof" }),
        apply: (input) =>
          Effect.sync(() => {
            applied.push(input);
            return Option.none();
          }),
      });
      expect(yield* coordinator.observe([service()])).toMatchObject([
        { status: "rejected", reason: "verification-failed" },
      ]);
      expect(applied).toHaveLength(0);
    }),
  );

  it.effect("re-applies cached endpoints without repeating host proof", () =>
    Effect.gen(function* () {
      const applied: Array<{
        environmentId: EnvironmentId;
        endpoints: ReadonlyArray<{ httpBaseUrl: string; hostKeyFingerprint: string }>;
      }> = [];
      let verified = 0;
      let now = 1_000;
      const coordinator = yield* makeDiscoveryCoordinator({
        getEntry: () => Effect.succeed(entry(HOST_KEY)),
        verify: () => {
          verified += 1;
          return Effect.succeed<DiscoveryVerification>({ ok: true });
        },
        apply: (input) =>
          Effect.sync(() => {
            applied.push(input);
            return Option.none();
          }),
        nowMillis: Effect.sync(() => now),
        verifiedCacheTtlMs: 1_000,
      });

      expect(yield* coordinator.observe([service()])).toMatchObject([
        { status: "verified", applied: true, cached: false },
      ]);
      expect(yield* coordinator.observe([service()])).toMatchObject([
        { status: "verified", applied: true, cached: true },
      ]);
      const expectedApplication = {
        environmentId: ENVIRONMENT_ID,
        endpoints: [
          {
            environmentId: ENVIRONMENT_ID,
            httpBaseUrl: "https://192.168.1.20:7455/",
            hostKeyFingerprint: HOST_KEY,
            kind: "lan",
            tlsTrust: "pinned-host",
            service: {
              serviceName: "T3 Code (Mac)",
              serviceType: "_t3code._tcp",
              serviceDomain: "local.",
            },
          },
        ],
      };
      expect(applied).toEqual([expectedApplication, expectedApplication]);
      expect(verified).toBe(1);

      now += 1_001;
      yield* coordinator.observe([service()]);
      expect(verified).toBe(2);
      yield* coordinator.reset;
      yield* coordinator.observe([service()]);
      expect(verified).toBe(3);
    }),
  );

  it.effect("groups LAN, USB and AWDL paths into one verified environment update", () =>
    Effect.gen(function* () {
      const applied: Array<{
        environmentId: EnvironmentId;
        endpoints: ReadonlyArray<VerifiedDiscoveredEndpoint>;
      }> = [];
      let verified = 0;
      const coordinator = yield* makeDiscoveryCoordinator({
        getEntry: () => Effect.succeed(entry(HOST_KEY)),
        verify: () => {
          verified += 1;
          return Effect.succeed<DiscoveryVerification>({ ok: true });
        },
        apply: (input) =>
          Effect.sync(() => {
            applied.push(input);
            return Option.none();
          }),
      });
      const base = {
        host: "studio-mac.local",
        httpBaseUrl: "https://studio-mac.local:7455/",
        serviceDomain: "local.",
      } as const;
      const outcomes = yield* coordinator.observe([
        service({
          ...base,
          transport: "lan",
          serviceInterface: "en0",
          connectAddress: "192.168.1.20",
        }),
        service({
          ...base,
          transport: "usb",
          serviceInterface: "en5",
          connectAddress: "169.254.35.2",
        }),
        service({
          ...base,
          transport: "awdl",
          serviceInterface: "awdl0",
          connectAddress: "fe80::1%awdl0",
        }),
      ]);

      expect(outcomes.every((outcome) => outcome.status === "verified" && outcome.applied)).toBe(
        true,
      );
      expect(verified).toBe(3);
      expect(applied).toHaveLength(1);
      expect(applied[0]?.environmentId).toBe(ENVIRONMENT_ID);
      expect(applied[0]?.endpoints.map((endpoint) => endpoint.kind)).toEqual([
        "lan",
        "usb",
        "awdl",
      ]);
      expect(new Set(applied[0]?.endpoints.map((endpoint) => endpoint.environmentId))).toEqual(
        new Set([ENVIRONMENT_ID]),
      );
      expect(new Set(applied[0]?.endpoints.map((endpoint) => endpoint.hostKeyFingerprint))).toEqual(
        new Set([HOST_KEY]),
      );
      expect(applied[0]?.endpoints[2]?.service).toMatchObject({
        serviceInterface: "awdl0",
        connectAddress: "fe80::1%awdl0",
      });
    }),
  );
});
