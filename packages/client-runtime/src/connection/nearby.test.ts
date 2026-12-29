import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { HostIdentityFingerprint } from "@t3tools/contracts/hostProof";
import { describe, expect, it } from "@effect/vitest";

import type { DiscoveredEnvironmentService } from "./discovery.ts";
import { discoveredServiceKey } from "./discovery.ts";
import { ConnectionTransientError } from "./model.ts";
import {
  NEARBY_AUTO_PAIR_RETRY_MS,
  type NearbyEnvironmentCandidate,
  reconcileNearbyCandidates,
} from "./nearby.ts";

const ENVIRONMENT_ID = "environment-1" as EnvironmentId;
const OTHER_ENVIRONMENT_ID = "environment-2" as EnvironmentId;
const HOST_KEY = "a".repeat(64) as HostIdentityFingerprint;
const OTHER_HOST_KEY = "b".repeat(64) as HostIdentityFingerprint;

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

function candidate(
  overrides: Partial<NearbyEnvironmentCandidate> = {},
): NearbyEnvironmentCandidate {
  return {
    service: service(),
    status: "available",
    autoPairing: false,
    ...overrides,
  };
}

const failure = () =>
  new ConnectionTransientError({ reason: "timeout", detail: "Host did not answer", hop: "device" });

function reconcile(input: Partial<Parameters<typeof reconcileNearbyCandidates>[0]> = {}) {
  return reconcileNearbyCandidates({
    services: [service()],
    previous: [],
    pinnedFingerprint: () => undefined,
    retryAfterMs: new Map(),
    now: 1_000,
    ...input,
  });
}

describe("nearby environment candidates", () => {
  it("offers a wired host for automatic pairing and a network host for a tap", () => {
    expect(
      reconcile({
        services: [service(), service({ environmentId: OTHER_ENVIRONMENT_ID, transport: "usb" })],
      }),
    ).toMatchObject([
      { status: "available", autoPairing: false },
      { status: "available", autoPairing: true },
    ]);
  });

  it("lists each host once when a scan repeats it", () => {
    expect(reconcile({ services: [service(), service()] })).toHaveLength(1);
  });

  it("marks a host this device already trusts as paired", () => {
    expect(reconcile({ pinnedFingerprint: () => HOST_KEY })).toMatchObject([{ status: "paired" }]);
  });

  it("flags a host that answers with a different identity than the saved one", () => {
    expect(reconcile({ pinnedFingerprint: () => OTHER_HOST_KEY })).toMatchObject([
      { status: "conflict" },
    ]);
  });

  it("keeps a pairing in flight through an unchanged scan", () => {
    const pairing = candidate({ status: "pairing" });
    expect(reconcile({ previous: [pairing] })).toEqual([pairing]);
  });

  it("keeps a network host's failure until the user taps it", () => {
    const error = failure();
    expect(reconcile({ previous: [candidate({ status: "error", error })] })).toMatchObject([
      { status: "error", error },
    ]);
  });

  it("retries a wired host after the failure window, not before", () => {
    const error = failure();
    const usb = service({ transport: "usb" });
    const failed = candidate({ service: usb, status: "error", autoPairing: true, error });
    const retryAfterMs = new Map([[discoveredServiceKey(usb), 1_000 + NEARBY_AUTO_PAIR_RETRY_MS]]);

    expect(
      reconcile({ services: [usb], previous: [failed], retryAfterMs, now: 1_000 }),
    ).toMatchObject([{ status: "error" }]);
    expect(
      reconcile({
        services: [usb],
        previous: [failed],
        retryAfterMs,
        now: 1_000 + NEARBY_AUTO_PAIR_RETRY_MS,
      }),
    ).toMatchObject([{ status: "available" }]);
  });
});
