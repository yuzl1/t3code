import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import {
  HOST_IDENTITY_FINGERPRINT_PATTERN,
  type HostIdentityFingerprint,
} from "@t3tools/contracts/hostProof";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";
import * as SubscriptionRef from "effect/SubscriptionRef";
import * as Clock from "effect/Clock";
import * as HttpClient from "effect/http/HttpClient";

import type { ConnectionCatalogEntry } from "./catalog.ts";
import { verifyRemoteHostIdentity } from "./hostIdentity.ts";
import * as EnvironmentRegistry from "./registry.ts";
import {
  type VerifiedDiscoveredEndpoint,
  entryHostKeyFingerprint,
  normalizeConnectAddress,
} from "./routes.ts";
import { fetchRemoteEnvironmentDescriptor } from "../environment/descriptor.ts";
import * as DirectTransport from "../platform/directTransport.ts";

export const ENVIRONMENT_DISCOVERY_SERVICE_TYPE = "_t3code._tcp";
export const ENVIRONMENT_DISCOVERY_PROTOCOL_VERSION = "1";
const isEnvironmentId = Schema.is(EnvironmentId);

const DISCOVERY_VERIFY_TIMEOUT_MS = 5_000;
const DEFAULT_VERIFIED_CACHE_TTL_MS = 30_000;

export type DiscoveredTransport = "lan" | "usb" | "awdl";

/** Raw result from a native Bonjour browser before TXT validation. */
export interface ScannedEnvironmentService {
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

/** A validated `_t3code._tcp` result. TXT remains a hint until host proof succeeds. */
export interface DiscoveredEnvironmentService {
  readonly name: string;
  readonly environmentId: EnvironmentId;
  readonly host: string;
  readonly port: number;
  readonly hostKeyFingerprint: HostIdentityFingerprint;
  readonly transport: DiscoveredTransport;
  readonly httpBaseUrl: string;
  readonly tlsTrust: "pinned-host";
  readonly serviceType: string;
  readonly serviceDomain: string;
  readonly serviceInterface?: string;
  readonly connectAddress?: string;
}

export type DiscoveryOutcome =
  | {
      readonly status: "verified";
      readonly environmentId: EnvironmentId;
      readonly service: DiscoveredEnvironmentService;
      readonly applied: boolean;
      readonly cached: boolean;
    }
  | {
      readonly status: "ignored";
      readonly reason: "unknown-environment" | "unpinned-environment" | "fingerprint-mismatch";
      readonly service: DiscoveredEnvironmentService;
    }
  | {
      readonly status: "rejected";
      readonly reason: "verification-failed" | "persistence-failed";
      readonly service: DiscoveredEnvironmentService;
    };

export interface DiscoveryVerification {
  readonly ok: boolean;
  readonly reason?: string;
}

export interface DiscoveryCoordinatorDependencies {
  readonly getEntry: (
    environmentId: EnvironmentId,
  ) => Effect.Effect<ConnectionCatalogEntry | undefined>;
  readonly verify: (input: {
    readonly service: DiscoveredEnvironmentService;
    readonly expectedHostKeyFingerprint: HostIdentityFingerprint;
  }) => Effect.Effect<DiscoveryVerification>;
  readonly apply: (input: {
    readonly environmentId: EnvironmentId;
    readonly endpoints: ReadonlyArray<VerifiedDiscoveredEndpoint>;
  }) => Effect.Effect<unknown, Error>;
  readonly nowMillis?: Effect.Effect<number>;
  readonly verifiedCacheTtlMs?: number;
}

export interface DiscoveryCoordinator {
  readonly observe: (
    services: ReadonlyArray<DiscoveredEnvironmentService>,
  ) => Effect.Effect<ReadonlyArray<DiscoveryOutcome>>;
  /** Drops verified-result shortcuts after a network path or foreground change. */
  readonly reset: Effect.Effect<void>;
}

function hostForUrl(host: string): string | null {
  const trimmed = host.trim();
  if (
    trimmed.length === 0 ||
    /[\s/?#@]/u.test(trimmed) ||
    trimmed.includes("%") ||
    trimmed === "." ||
    trimmed === ".."
  ) {
    return null;
  }
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) return trimmed;
  return trimmed.includes(":") ? `[${trimmed}]` : trimmed;
}

function isLoopbackOrUnspecified(hostname: string): boolean {
  const normalized = hostname.replace(/^\[|\]$/gu, "").toLowerCase();
  return (
    normalized === "localhost" ||
    normalized.endsWith(".localhost") ||
    normalized === "0.0.0.0" ||
    normalized === "::" ||
    normalized === "::1" ||
    /^127\./u.test(normalized)
  );
}

function isIpv6LinkLocal(address: string): boolean {
  const withoutScope = (address.split("%", 1)[0] ?? address).toLowerCase();
  return (
    withoutScope.startsWith("fe8") ||
    withoutScope.startsWith("fe9") ||
    withoutScope.startsWith("fea") ||
    withoutScope.startsWith("feb")
  );
}

function isAwdlInterface(name: string): boolean {
  return /^awdl\d*$/iu.test(name);
}

function discoveredHttpBaseUrl(host: string, port: number): string | null {
  if (!Number.isInteger(port) || port < 1 || port > 65_535) return null;
  const formatted = hostForUrl(host);
  if (formatted === null) return null;
  let url: URL;
  try {
    url = new URL(`https://${formatted}:${port}/`);
  } catch {
    return null;
  }
  if (
    url.username.length > 0 ||
    url.password.length > 0 ||
    url.pathname !== "/" ||
    url.search.length > 0 ||
    url.hash.length > 0 ||
    isLoopbackOrUnspecified(url.hostname)
  ) {
    return null;
  }
  return `${url.origin}/`;
}

/** Validates native TXT metadata without treating its fingerprint as verified identity. */
export function parseDiscoveredEnvironmentService(
  input: ScannedEnvironmentService,
): DiscoveredEnvironmentService | null {
  const serviceType = input.serviceType.trim().replace(/\.$/u, "");
  if (serviceType !== ENVIRONMENT_DISCOVERY_SERVICE_TYPE) return null;
  const serviceDomain = (input.serviceDomain?.trim() || "local.").replace(/\.$/u, "") + ".";
  if (
    serviceDomain.length > 256 ||
    /[\s/?#@]/u.test(serviceDomain) ||
    serviceDomain.startsWith(".")
  ) {
    return null;
  }
  const serviceInterface = input.serviceInterface?.trim();
  if (
    serviceInterface !== undefined &&
    (serviceInterface.length === 0 ||
      serviceInterface.length > 64 ||
      /[^A-Za-z0-9_.:-]/u.test(serviceInterface))
  ) {
    return null;
  }
  const connectAddress = normalizeConnectAddress(input.connectAddress);
  if (connectAddress === null) return null;
  if (
    input.txt.v !== ENVIRONMENT_DISCOVERY_PROTOCOL_VERSION ||
    input.txt.tls !== "1" ||
    (input.transport !== "lan" && input.transport !== "usb" && input.transport !== "awdl")
  ) {
    return null;
  }
  if (
    input.transport === "awdl" &&
    (serviceInterface === undefined ||
      !isAwdlInterface(serviceInterface) ||
      connectAddress === undefined ||
      !isIpv6LinkLocal(connectAddress) ||
      connectAddress.split("%", 2)[1] !== serviceInterface)
  ) {
    return null;
  }
  if (
    typeof input.txt.env !== "string" ||
    !isEnvironmentId(input.txt.env) ||
    typeof input.txt.hk !== "string" ||
    !HOST_IDENTITY_FINGERPRINT_PATTERN.test(input.txt.hk)
  ) {
    return null;
  }
  const httpBaseUrl = discoveredHttpBaseUrl(input.host, input.port);
  if (httpBaseUrl === null) return null;
  return {
    name: input.name.trim() || "T3 Code",
    environmentId: input.txt.env,
    host: input.host.trim(),
    port: input.port,
    hostKeyFingerprint: input.txt.hk as HostIdentityFingerprint,
    transport: input.transport,
    httpBaseUrl,
    tlsTrust: "pinned-host",
    serviceType,
    serviceDomain,
    ...(serviceInterface === undefined ? {} : { serviceInterface }),
    ...(connectAddress === undefined ? {} : { connectAddress }),
  };
}

const serviceKey = (service: DiscoveredEnvironmentService): string =>
  [
    service.environmentId,
    service.httpBaseUrl,
    service.hostKeyFingerprint,
    service.transport,
    service.name,
    service.serviceType,
    service.serviceDomain,
    service.serviceInterface ?? "",
    service.connectAddress ?? "",
  ].join("\u0000");

/**
 * Verifies scanner output against already-paired hosts, then adds routes without
 * creating an environment, replacing credentials, or deleting any saved route.
 */
export const makeDiscoveryCoordinator = Effect.fn("connection.discovery.makeCoordinator")(
  function* (dependencies: DiscoveryCoordinatorDependencies) {
    const lock = yield* Semaphore.make(1);
    const verifiedUntilMs = new Map<string, number>();
    const ttlMs = dependencies.verifiedCacheTtlMs ?? DEFAULT_VERIFIED_CACHE_TTL_MS;

    const observe = Effect.fn("connection.discovery.observe")(function* (
      services: ReadonlyArray<DiscoveredEnvironmentService>,
    ) {
      const unique = new Map<string, DiscoveredEnvironmentService>();
      for (const service of services) unique.set(serviceKey(service), service);
      if (unique.size === 0) return [];

      const now = yield* dependencies.nowMillis ?? Clock.currentTimeMillis;
      const outcomes: Array<DiscoveryOutcome> = [];
      const pending = new Map<
        EnvironmentId,
        {
          readonly services: Array<{
            readonly service: DiscoveredEnvironmentService;
            readonly cached: boolean;
          }>;
          readonly endpoints: Array<VerifiedDiscoveredEndpoint>;
        }
      >();

      for (const [key, service] of unique) {
        const entry = yield* dependencies.getEntry(service.environmentId);
        if (entry === undefined) {
          outcomes.push({ status: "ignored", reason: "unknown-environment", service });
          continue;
        }
        const pinned = entryHostKeyFingerprint(entry);
        if (pinned === undefined) {
          outcomes.push({ status: "ignored", reason: "unpinned-environment", service });
          continue;
        }
        if (pinned !== service.hostKeyFingerprint) {
          outcomes.push({ status: "ignored", reason: "fingerprint-mismatch", service });
          continue;
        }
        if (ttlMs > 0 && now < (verifiedUntilMs.get(key) ?? -Infinity)) {
          const group = pending.get(service.environmentId) ?? { services: [], endpoints: [] };
          group.services.push({ service, cached: true });
          group.endpoints.push({
            environmentId: service.environmentId,
            httpBaseUrl: service.httpBaseUrl,
            hostKeyFingerprint: service.hostKeyFingerprint,
            kind: service.transport,
            tlsTrust: service.tlsTrust,
            service: {
              serviceName: service.name,
              serviceType: service.serviceType,
              serviceDomain: service.serviceDomain,
              ...(service.serviceInterface === undefined
                ? {}
                : { serviceInterface: service.serviceInterface }),
              ...(service.connectAddress === undefined
                ? {}
                : { connectAddress: service.connectAddress }),
            },
          });
          pending.set(service.environmentId, group);
          continue;
        }

        const verification = yield* dependencies
          .verify({ service, expectedHostKeyFingerprint: pinned })
          .pipe(
            Effect.catchCause(() => Effect.succeed({ ok: false, reason: "verification-error" })),
          );
        if (!verification.ok) {
          outcomes.push({ status: "rejected", reason: "verification-failed", service });
          continue;
        }
        const group = pending.get(service.environmentId) ?? { services: [], endpoints: [] };
        group.services.push({ service, cached: false });
        group.endpoints.push({
          environmentId: service.environmentId,
          httpBaseUrl: service.httpBaseUrl,
          hostKeyFingerprint: service.hostKeyFingerprint,
          kind: service.transport,
          tlsTrust: service.tlsTrust,
          service: {
            serviceName: service.name,
            serviceType: service.serviceType,
            serviceDomain: service.serviceDomain,
            ...(service.serviceInterface === undefined
              ? {}
              : { serviceInterface: service.serviceInterface }),
            ...(service.connectAddress === undefined
              ? {}
              : { connectAddress: service.connectAddress }),
          },
        });
        pending.set(service.environmentId, group);
      }

      for (const [environmentId, group] of pending) {
        const applied = yield* dependencies
          .apply({ environmentId, endpoints: group.endpoints })
          .pipe(
            Effect.as(true),
            Effect.catchCause(() => Effect.succeed(false)),
          );
        for (const { service, cached } of group.services) {
          if (!applied) {
            outcomes.push({ status: "rejected", reason: "persistence-failed", service });
            continue;
          }
          if (!cached && ttlMs > 0) verifiedUntilMs.set(serviceKey(service), now + ttlMs);
          outcomes.push({
            status: "verified",
            environmentId,
            service,
            applied: true,
            cached,
          });
        }
      }
      return outcomes;
    });

    return {
      observe: (services) => lock.withPermits(1)(observe(services)),
      reset: Effect.sync(() => verifiedUntilMs.clear()),
    } satisfies DiscoveryCoordinator;
  },
);

const verifyDiscoveredService = Effect.fn("connection.discovery.verifyDiscoveredService")(
  function* (
    service: DiscoveredEnvironmentService,
    expectedHostKeyFingerprint: HostIdentityFingerprint,
  ) {
    const verified = yield* verifyRemoteHostIdentity({
      httpBaseUrl: service.httpBaseUrl,
      expectedEnvironmentId: service.environmentId,
      expectedHostKeyFingerprint,
      timeoutMs: DISCOVERY_VERIFY_TIMEOUT_MS,
    }).pipe(
      Effect.match({
        onSuccess: (fingerprint) => fingerprint === expectedHostKeyFingerprint,
        onFailure: () => false,
      }),
    );
    if (!verified) return { ok: false, reason: "host-proof" } satisfies DiscoveryVerification;

    const descriptor = yield* fetchRemoteEnvironmentDescriptor({
      httpBaseUrl: service.httpBaseUrl,
      timeoutMs: DISCOVERY_VERIFY_TIMEOUT_MS,
      hedge: false,
    }).pipe(
      Effect.match({
        onSuccess: (value) => value,
        onFailure: () => null,
      }),
    );
    if (
      descriptor === null ||
      descriptor.environmentId !== service.environmentId ||
      descriptor.transportIdentity?.hostKeyFingerprint !== expectedHostKeyFingerprint ||
      descriptor.transportIdentity.tlsPort !== service.port
    ) {
      return { ok: false, reason: "descriptor" } satisfies DiscoveryVerification;
    }
    return { ok: true } satisfies DiscoveryVerification;
  },
);

export class EnvironmentDiscovery extends Context.Service<
  EnvironmentDiscovery,
  DiscoveryCoordinator
>()("@t3tools/client-runtime/connection/discovery/EnvironmentDiscovery") {}

export const layer = Layer.effect(
  EnvironmentDiscovery,
  Effect.gen(function* () {
    const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
    const httpClient = yield* HttpClient.HttpClient;
    const directTransport = yield* DirectTransport.DirectTransport;
    const coordinator = yield* makeDiscoveryCoordinator({
      getEntry: (environmentId) =>
        SubscriptionRef.get(registry.entries).pipe(
          Effect.map((entries) => entries.get(environmentId)),
        ),
      verify: ({ service, expectedHostKeyFingerprint }) =>
        verifyDiscoveredService(service, expectedHostKeyFingerprint).pipe(
          Effect.provideServiceEffect(
            HttpClient.HttpClient,
            directTransport.httpClientFor(
              {
                httpBaseUrl: service.httpBaseUrl,
                hostKeyFingerprint: service.hostKeyFingerprint,
                tlsTrust: service.tlsTrust,
                transport: service.transport,
                service: {
                  serviceName: service.name,
                  serviceType: service.serviceType,
                  serviceDomain: service.serviceDomain,
                  ...(service.serviceInterface === undefined
                    ? {}
                    : { serviceInterface: service.serviceInterface }),
                  ...(service.connectAddress === undefined
                    ? {}
                    : { connectAddress: service.connectAddress }),
                },
              },
              httpClient,
            ),
          ),
          Effect.match({
            onSuccess: (verification) => verification,
            onFailure: () => ({ ok: false, reason: "tls" }) satisfies DiscoveryVerification,
          }),
        ),
      apply: registry.applyVerifiedDiscoveredEndpoints,
    });
    return EnvironmentDiscovery.of(coordinator);
  }),
);

export const resolveDiscoveredEndpoints = (
  outcomes: ReadonlyArray<DiscoveryOutcome>,
): ReadonlyArray<VerifiedDiscoveredEndpoint> =>
  outcomes.flatMap((outcome): ReadonlyArray<VerifiedDiscoveredEndpoint> =>
    outcome.status === "verified"
      ? [
          {
            environmentId: outcome.environmentId,
            httpBaseUrl: outcome.service.httpBaseUrl,
            hostKeyFingerprint: outcome.service.hostKeyFingerprint,
            kind: outcome.service.transport,
            tlsTrust: outcome.service.tlsTrust,
            service: {
              serviceName: outcome.service.name,
              serviceType: outcome.service.serviceType,
              serviceDomain: outcome.service.serviceDomain,
              ...(outcome.service.serviceInterface === undefined
                ? {}
                : { serviceInterface: outcome.service.serviceInterface }),
              ...(outcome.service.connectAddress === undefined
                ? {}
                : { connectAddress: outcome.service.connectAddress }),
            },
          },
        ]
      : [],
  );
