import {
  isLocalLoopbackHost,
  isPrivateNetworkHost,
  isSharedAddressSpaceHost,
  isTailnetHost,
  normalizeHostname,
} from "@t3tools/shared/hostClassification";
import { parseUrl } from "@t3tools/shared/url";
import { HOST_IDENTITY_FINGERPRINT_PATTERN } from "@t3tools/contracts/hostProof";
import type { DesktopSshEnvironmentTarget } from "@t3tools/contracts/ipc";
import type { DirectTlsTrust, ServerDirectEndpointKind } from "@t3tools/contracts/server";
import * as Option from "effect/Option";

import {
  BearerConnectionProfile,
  type ConnectionCatalogEntry,
  type ConnectionProfile,
  type ConnectionRoute,
  resolveRouteTlsTrust,
  serviceRouteForProfile,
} from "./catalog.ts";
import {
  BearerConnectionTarget,
  type ConnectionTarget,
  type DirectServiceRoute,
  type PreparedConnection,
  PrimaryConnectionTarget,
  RelayConnectionTarget,
  SshConnectionTarget,
} from "./model.ts";
import { mSource, msg } from "gt-i18n";
import type { M } from "gt-i18n";

export type ConnectionRouteKind =
  | "relay"
  | "loopback"
  | "usb"
  | "awdl"
  | "lan"
  | "tailnet"
  | "vpn"
  | "remote"
  | "public"
  | "ssh";

export const RELAY_ROUTE_ID = "relay";

const HOST_CREDENTIAL_ID_PREFIX = "host:";

export function connectionRouteId(target: ConnectionTarget): string {
  switch (target._tag) {
    case "PrimaryConnectionTarget":
      return "primary";
    case "RelayConnectionTarget":
      return RELAY_ROUTE_ID;
    case "BearerConnectionTarget":
    case "SshConnectionTarget":
      return target.connectionId;
  }
}

export function connectionRoutes(
  entry: Pick<ConnectionCatalogEntry, "target" | "profile" | "alternateRoutes">,
): ReadonlyArray<ConnectionRoute> {
  return [{ target: entry.target, profile: entry.profile }, ...(entry.alternateRoutes ?? [])];
}

export function entryWithRoutes(
  entry: ConnectionCatalogEntry,
  routes: ReadonlyArray<ConnectionRoute>,
): ConnectionCatalogEntry {
  const inherited = routesHostKeyFingerprint(routes);
  const filled =
    inherited === undefined
      ? routes
      : routes.map((route) => routeWithInheritedHostKey(route, inherited));
  const [first, ...rest] = filled;
  if (first === undefined) {
    throw new Error("A saved environment needs at least one route.");
  }
  const { alternateRoutes: _previous, ...base } = entry;
  return {
    ...base,
    target: first.target,
    profile: first.profile,
    ...(rest.length === 0 ? {} : { alternateRoutes: rest }),
  };
}

/**
 * One attempt carries only the route it dials, so it must still see the host key
 * the environment's other routes prove: an HTTPS route that lost its pin falls
 * back to the platform's TLS trust, which no self-signed host can pass.
 */
export function routeEntry(
  entry: ConnectionCatalogEntry,
  route: ConnectionRoute,
): ConnectionCatalogEntry {
  const inherited = routesHostKeyFingerprint([...connectionRoutes(entry), route]);
  const dialled = inherited === undefined ? route : routeWithInheritedHostKey(route, inherited);
  return entryWithRoutes(entry, [dialled]);
}

function targetWithLabel(target: ConnectionTarget, label: string): ConnectionTarget {
  switch (target._tag) {
    case "PrimaryConnectionTarget":
      return new PrimaryConnectionTarget({ ...target, label });
    case "BearerConnectionTarget":
      return new BearerConnectionTarget({ ...target, label });
    case "RelayConnectionTarget":
      return new RelayConnectionTarget({ ...target, label });
    case "SshConnectionTarget":
      return new SshConnectionTarget({ ...target, label });
  }
}

/** Every route of an environment shows the name its server reports; null when all already do. */
export function routesWithLabel(
  routes: ReadonlyArray<ConnectionRoute>,
  label: string,
): ReadonlyArray<ConnectionRoute> | null {
  if (routes.every(({ target }) => target.label === label)) return null;
  return routes.map((route) => ({ ...route, target: targetWithLabel(route.target, label) }));
}

export function entryWithLabel(
  entry: ConnectionCatalogEntry,
  label: string,
): ConnectionCatalogEntry {
  const routes = routesWithLabel(connectionRoutes(entry), label);
  return routes === null ? entry : entryWithRoutes(entry, routes);
}

export function routeHttpBaseUrl(route: ConnectionRoute): string | null {
  if (route.target._tag === "PrimaryConnectionTarget") return route.target.httpBaseUrl;
  const profile = Option.getOrNull(route.profile);
  return profile?._tag === "BearerConnectionProfile" ? profile.httpBaseUrl : null;
}

function routeHostname(route: ConnectionRoute): string | null {
  const httpBaseUrl = routeHttpBaseUrl(route);
  if (httpBaseUrl === null) return null;
  try {
    return new URL(httpBaseUrl).hostname;
  } catch {
    return null;
  }
}

export function directAddressKind(hostname: string, tailscale = false) {
  if (isLocalLoopbackHost(hostname)) return "loopback";
  if (tailscale || isTailnetHost(hostname)) return "tailnet";
  if (isSharedAddressSpaceHost(hostname)) return "vpn";
  // OpenWrt and many home routers name LAN hosts under `.lan`.
  return isPrivateNetworkHost(hostname) || normalizeHostname(hostname).endsWith(".lan")
    ? "lan"
    : "public";
}

export function hostCredentialConnectionId(
  environmentId: string,
  hostKeyFingerprint: string,
): string {
  return `${HOST_CREDENTIAL_ID_PREFIX}${environmentId}:${hostKeyFingerprint}`;
}

export function bearerConnectionId(
  environmentId: string,
  httpBaseUrl: string,
  hostKeyFingerprint?: string,
  service?: DirectServiceRoute,
): string {
  const serviceKey = directServiceKey(service);
  const route = `bearer:${environmentId}:${new URL(httpBaseUrl).origin}${
    serviceKey === null ? "" : `#svc=${encodeURIComponent(serviceKey)}`
  }`;
  return hostKeyFingerprint === undefined
    ? route
    : `${route}@${hostCredentialConnectionId(environmentId, hostKeyFingerprint)}`;
}

export function credentialIdForRoute(route: ConnectionRoute): string {
  return credentialIdForConnection(
    connectionRouteId(route.target),
    Option.getOrNull(route.profile),
  );
}

export function credentialIdForConnection(
  connectionId: string,
  profile?: ConnectionProfile | null,
): string {
  return profile?._tag === "BearerConnectionProfile" && profile.hostKeyFingerprint !== undefined
    ? hostCredentialConnectionId(profile.environmentId, profile.hostKeyFingerprint)
    : credentialConnectionId(connectionId);
}

export function entryHostKeyFingerprint(
  entry: Pick<ConnectionCatalogEntry, "target" | "profile" | "alternateRoutes">,
): string | undefined {
  return routesHostKeyFingerprint(connectionRoutes(entry));
}

/**
 * The key a saved connection id already names, as `bearer…@host:<env>:<key>` and
 * `learned…@host:<env>:<key>` spell it. A profile can lose its pin; its id cannot.
 */
export function connectionIdHostKeyFingerprint(connectionId: string): string | undefined {
  const suffix = `@${HOST_CREDENTIAL_ID_PREFIX}`;
  const at = connectionId.lastIndexOf(suffix);
  if (at === -1) return undefined;
  const [, environmentId, hostKeyFingerprint] = connectionId.slice(at + 1).split(":");
  if (environmentId === undefined || hostKeyFingerprint === undefined) return undefined;
  if (!HOST_IDENTITY_FINGERPRINT_PATTERN.test(hostKeyFingerprint)) return undefined;
  return hostKeyFingerprint;
}

export function routeHostKeyFingerprint(route: ConnectionRoute): string | undefined {
  const profile = Option.getOrNull(route.profile);
  if (profile?._tag === "BearerConnectionProfile" && profile.hostKeyFingerprint !== undefined) {
    return profile.hostKeyFingerprint;
  }
  return connectionIdHostKeyFingerprint(connectionRouteId(route.target));
}

/** Every route of one environment reaches the same host, so all of them share its key. */
export function routesHostKeyFingerprint(
  routes: ReadonlyArray<ConnectionRoute>,
): string | undefined {
  for (const route of routes) {
    const hostKeyFingerprint = routeHostKeyFingerprint(route);
    if (hostKeyFingerprint !== undefined) return hostKeyFingerprint;
  }
  return undefined;
}

/**
 * Plain HTTP keeps its profile unchanged on purpose: a pinned host may only dial
 * TLS or loopback, and a LAN address that answered unauthenticated proves nothing.
 */
export function routeWithInheritedHostKey(
  route: ConnectionRoute,
  hostKeyFingerprint: string,
): ConnectionRoute {
  const profile = Option.getOrNull(route.profile);
  if (profile?._tag !== "BearerConnectionProfile") return route;
  if (profile.hostKeyFingerprint !== undefined) return route;
  if (!profile.httpBaseUrl.startsWith("https:")) return route;
  if (profile.environmentId !== route.target.environmentId) return route;
  return {
    ...route,
    profile: Option.some(new BearerConnectionProfile({ ...profile, hostKeyFingerprint })),
  };
}

export function connectionRouteKind(route: ConnectionRoute): ConnectionRouteKind {
  switch (route.target._tag) {
    case "RelayConnectionTarget":
      return "relay";
    case "SshConnectionTarget":
      return "ssh";
    case "PrimaryConnectionTarget":
    case "BearerConnectionTarget": {
      const hostname = routeHostname(route);
      if (hostname === null) return "public";
      const profile = Option.getOrNull(route.profile);
      if (profile?._tag === "BearerConnectionProfile") {
        switch (profile.transport) {
          case "usb":
            return "usb";
          case "awdl":
            return "awdl";
          case "remote":
            return "remote";
          case "lan":
            return "lan";
          case "tailnet":
            return "tailnet";
        }
      }
      return directAddressKind(
        hostname,
        profile?._tag === "BearerConnectionProfile" && profile.network === "tailscale",
      );
    }
  }
}

/** A moving address keeps its host only when it is loopback or pinned to a verified host key. */
export function routeKeepsItsHost(route: ConnectionRoute): boolean {
  const profile = Option.getOrNull(route.profile);
  if (profile?._tag === "BearerConnectionProfile" && profile.hostKeyFingerprint !== undefined) {
    return routeHttpBaseUrl(route)?.startsWith("https:") === true;
  }
  return connectionRouteKind(route) === "loopback";
}

/**
 * Whether uploads reach the server with no relay, tunnel, or forward between. Only then may a
 * file pass the usual size cap, and the server checks the same from its side.
 *
 * The server can confirm a Tailscale peer even when the client dials a custom domain.
 */
export function isDirectUploadConnection(
  connection: Pick<PreparedConnection, "target" | "httpBaseUrl"> | null,
  tailscalePeer = false,
): boolean {
  const tag = connection?.target._tag;
  if (tag !== "PrimaryConnectionTarget" && tag !== "BearerConnectionTarget") return false;
  try {
    const kind = directAddressKind(new URL(connection!.httpBaseUrl).hostname, tailscalePeer);
    return kind === "loopback" || kind === "lan" || kind === "tailnet" || kind === "vpn";
  } catch {
    return false;
  }
}

/** The kind of route that holds uploads to the usual size cap; null when direct or not connected. */
export type IndirectUploadRoute = "t3-connect" | "other";

export function indirectUploadRoute(
  connection: Pick<PreparedConnection, "target" | "httpBaseUrl"> | null,
  tailscalePeer = false,
): IndirectUploadRoute | null {
  if (connection === null || isDirectUploadConnection(connection, tailscalePeer)) return null;
  return connection.target._tag === "RelayConnectionTarget" ? "t3-connect" : "other";
}

/** A loopback or LAN host answers within a few seconds or is not there. */
export function isNearbyAddress(httpBaseUrl: string): boolean {
  try {
    const kind = directAddressKind(new URL(httpBaseUrl).hostname);
    return kind === "loopback" || kind === "lan";
  } catch {
    return false;
  }
}

const ROUTE_KIND_RANK: Record<ConnectionRouteKind, number> = {
  loopback: 0,
  usb: 1,
  // A LAN route is the normal way home; AWDL is a peer-to-peer link that only
  // answers while both devices are awake and near each other.
  lan: 2,
  awdl: 3,
  tailnet: 4,
  vpn: 5,
  remote: 6,
  public: 7,
  ssh: 8,
  relay: 9,
};

export function insertRoute(
  routes: ReadonlyArray<ConnectionRoute>,
  route: ConnectionRoute,
  { aheadOfSameKind = false }: { readonly aheadOfSameKind?: boolean } = {},
): ReadonlyArray<ConnectionRoute> {
  const kind = connectionRouteKind(route);
  const rank = ROUTE_KIND_RANK[kind];
  const index = routes.findIndex((existing) => {
    const existingKind = connectionRouteKind(existing);
    return ROUTE_KIND_RANK[existingKind] > rank || (aheadOfSameKind && existingKind === kind);
  });
  return index === -1
    ? [...routes, route]
    : [...routes.slice(0, index), route, ...routes.slice(index)];
}

export function upsertRoute(
  routes: ReadonlyArray<ConnectionRoute>,
  route: ConnectionRoute,
): ReadonlyArray<ConnectionRoute> {
  const id = connectionRouteId(route.target);
  return routes.some((existing) => connectionRouteId(existing.target) === id)
    ? routes.map((existing) => (connectionRouteId(existing.target) === id ? route : existing))
    : // A route paired at a new address, such as localhost beside a saved
      // 127.0.0.1, goes first among its kind so its fresh credential connects.
      insertRoute(routes, route, { aheadOfSameKind: true });
}

export function findRouteToSameAddress(
  routes: ReadonlyArray<ConnectionRoute>,
  route: ConnectionRoute,
): ConnectionRoute | undefined {
  const baseKey = routeAddressBaseKey(route);
  if (baseKey === null) return undefined;
  const serviceKey = routeAddressServiceKey(route);
  const sameBase = routes.filter((existing) => routeAddressBaseKey(existing) === baseKey);
  if (serviceKey !== null) {
    const exact = sameBase.find(
      (existing) =>
        routeAddressServiceKey(existing) !== null &&
        routeAddressServiceKey(existing) === serviceKey,
    );
    if (exact !== undefined) return exact;
  }
  // A catalog saved before Bonjour metadata existed has no service key. Keep
  // matching it by URL, while preserving separately advertised services on
  // the same origin when both sides carry metadata.
  return sameBase.find(
    (existing) => serviceKey === null || routeAddressServiceKey(existing) === null,
  );
}

function routeAddressBaseKey(route: ConnectionRoute): string | null {
  const profile = Option.getOrNull(route.profile);
  switch (profile?._tag) {
    case "BearerConnectionProfile":
      return `bearer:${profile.httpBaseUrl.replace(/\/+$/, "")}`;
    case "SshConnectionProfile":
      return `ssh:${sshTargetKey(profile.target)}`;
    default:
      return null;
  }
}

function routeAddressServiceKey(route: ConnectionRoute): string | null {
  const profile = Option.getOrNull(route.profile);
  return profile?._tag === "BearerConnectionProfile"
    ? directServiceKey(serviceRouteForProfile(profile))
    : null;
}

export const T3_CONNECT_NAME = "T3 Connect";

/** What a direct address is called; a public one by its hostname. */
export function addressLabelText(
  kind: Exclude<ConnectionRouteKind, "relay" | "ssh">,
  httpBaseUrl: string | null,
  resolve: M = mSource,
): string {
  switch (kind) {
    case "loopback":
      return resolve(msg("This device"));
    case "usb":
      return resolve(msg("USB"));
    case "awdl":
      return resolve(msg("Direct"));
    case "lan":
      return "LAN";
    case "tailnet":
      // Tailscale Serve answers over HTTPS on the machine's name; the same machine's
      // plain address is another route, so the two are told apart.
      return httpBaseUrl?.startsWith("https:") === true
        ? resolve(msg("Tailscale HTTPS"))
        : "Tailscale";
    case "vpn":
      return "VPN";
    case "remote":
      return resolve(msg("Remote Access"));
    case "public":
      return (
        (httpBaseUrl === null ? null : (parseUrl(httpBaseUrl)?.hostname ?? null)) ??
        resolve(msg("Remote link"))
      );
  }
}

/** @public */
export function connectionRouteLabelText(route: ConnectionRoute, resolve: M = mSource): string {
  const kind = connectionRouteKind(route);
  switch (kind) {
    case "relay":
      return T3_CONNECT_NAME;
    case "ssh": {
      const profile = Option.getOrNull(route.profile);
      return profile?._tag === "SshConnectionProfile"
        ? `SSH ${profile.target.username ? `${profile.target.username}@` : ""}${profile.target.hostname}`
        : "SSH";
    }
    default:
      return addressLabelText(kind, routeHttpBaseUrl(route), resolve);
  }
}

export function connectionRouteAddress(route: ConnectionRoute): string | null {
  if (route.target._tag === "SshConnectionTarget") {
    const profile = Option.getOrNull(route.profile);
    return profile?._tag === "SshConnectionProfile" ? profile.target.alias : null;
  }
  return routeHttpBaseUrl(route);
}

/** Learned routes alone must not make relay environments manually retryable. */
export const hasSavedBearerRoute = (entry: ConnectionCatalogEntry) =>
  connectionRoutes(entry).some((r) => !isLearned(r) && r.target._tag === "BearerConnectionTarget");

export function hasRelayRoute(
  entry: Pick<ConnectionCatalogEntry, "target" | "alternateRoutes">,
): boolean {
  return [entry.target, ...(entry.alternateRoutes ?? []).map((route) => route.target)].some(
    (target) => target._tag === "RelayConnectionTarget",
  );
}

export function mergeLearnedRoutes(input: {
  readonly entry: ConnectionCatalogEntry;
  readonly activeRoute: ConnectionRoute;
  readonly reported: ReadonlyArray<ReportedEndpoint>;
  /** Plain HTTP routes are unusable from an HTTPS page (mixed content). */
  readonly allowInsecure: boolean;
}): ReadonlyArray<ConnectionRoute> | null {
  return mergeReportedRoutes({ ...input, reconcileRemoteRoutes: true });
}

export interface VerifiedDiscoveredEndpoint {
  readonly environmentId: ConnectionRoute["target"]["environmentId"];
  readonly httpBaseUrl: string;
  readonly hostKeyFingerprint: string;
  readonly kind?: ServerDirectEndpointKind;
  readonly tlsTrust?: DirectTlsTrust;
  readonly service?: DirectServiceRoute;
}

/**
 * Adds host-proofed discovery routes without repairing or creating an environment.
 * Endpoints must prove the saved host key, and existing routes are never erased.
 */
export function mergeVerifiedDiscoveredRoutes(input: {
  readonly entry: ConnectionCatalogEntry;
  readonly endpoints: ReadonlyArray<VerifiedDiscoveredEndpoint>;
}): ReadonlyArray<ConnectionRoute> | null {
  const { entry } = input;
  const knownHostKeyFingerprint = entryHostKeyFingerprint(entry);
  if (knownHostKeyFingerprint === undefined) return null;
  const credentialSource = connectionRoutes(entry).find((route) => {
    const profile = Option.getOrNull(route.profile);
    return (
      route.target._tag === "BearerConnectionTarget" &&
      profile?._tag === "BearerConnectionProfile" &&
      profile.hostKeyFingerprint === knownHostKeyFingerprint
    );
  });
  if (credentialSource === undefined) return null;
  const verified = input.endpoints.flatMap((endpoint): ReadonlyArray<ReportedEndpoint> => {
    if (
      endpoint.environmentId !== entry.target.environmentId ||
      endpoint.hostKeyFingerprint !== knownHostKeyFingerprint
    ) {
      return [];
    }
    return [
      {
        httpBaseUrl: endpoint.httpBaseUrl,
        ...(endpoint.kind === undefined ? {} : { kind: endpoint.kind }),
        ...(endpoint.tlsTrust === undefined ? {} : { tlsTrust: endpoint.tlsTrust }),
        ...(endpoint.service === undefined ? {} : { service: endpoint.service }),
      },
    ];
  });
  if (verified.length === 0) return null;
  return mergeReportedRoutes({
    entry,
    activeRoute: credentialSource,
    reported: verified,
    allowInsecure: false,
    reconcileRemoteRoutes: false,
  });
}

function mergeReportedRoutes(input: {
  readonly entry: ConnectionCatalogEntry;
  readonly activeRoute: ConnectionRoute;
  readonly reported: ReadonlyArray<ReportedEndpoint>;
  readonly allowInsecure: boolean;
  readonly reconcileRemoteRoutes: boolean;
}): ReadonlyArray<ConnectionRoute> | null {
  const { entry } = input;
  const active = input.activeRoute.target;
  const saved = connectionRoutes(entry);
  if (active._tag !== "RelayConnectionTarget" && active._tag !== "BearerConnectionTarget") {
    return null;
  }
  const activeProfile = Option.getOrNull(input.activeRoute.profile);
  const knownHostKeyFingerprint =
    (activeProfile?._tag === "BearerConnectionProfile"
      ? activeProfile.hostKeyFingerprint
      : undefined) ?? entryHostKeyFingerprint(entry);
  const authorization =
    active._tag === "RelayConnectionTarget" ||
    (activeProfile?._tag === "BearerConnectionProfile" &&
      activeProfile.authorization === "t3-connect")
      ? ("t3-connect" as const)
      : undefined;
  const sharedCredential =
    authorization === undefined && active._tag === "BearerConnectionTarget"
      ? knownHostKeyFingerprint !== undefined
        ? hostCredentialConnectionId(active.environmentId, knownHostKeyFingerprint)
        : credentialConnectionId(active.connectionId)
      : undefined;
  const reported = new Map<string, ReportedRouteEndpoint>();
  const tailscaleOrigins = new Set<string>();
  for (const endpoint of input.reported) {
    if (
      knownHostKeyFingerprint !== undefined &&
      endpoint.hostKeyFingerprint !== undefined &&
      endpoint.hostKeyFingerprint !== knownHostKeyFingerprint
    ) {
      continue;
    }
    const url = parseReportedEndpointUrl(endpoint.httpBaseUrl);
    if (url === null) continue;
    if (url.protocol === "http:" && !input.allowInsecure) continue;
    // A loopback address names whichever device opens it, never the server.
    if (isLocalLoopbackHost(url.hostname)) continue;
    const normalizedService = normalizeDirectService(endpoint.service);
    reported.set(reportedRouteKey(url.origin, normalizedService), {
      url,
      ...(endpoint.kind === undefined ? {} : { kind: endpoint.kind }),
      ...(endpoint.tlsTrust === undefined ? {} : { tlsTrust: endpoint.tlsTrust }),
      ...(normalizedService === undefined ? {} : { service: normalizedService }),
    });
    if (endpoint.kind === "tailnet") tailscaleOrigins.add(url.origin);
  }
  const kept: Array<ConnectionRoute> = [];
  const representedReportedKeys = new Set<string>();
  const keptLearnedRoutes = new Set<string>();
  for (const route of saved) {
    const origin = parseRouteOrigin(route);
    const routeProfile = Option.getOrNull(route.profile);
    const routeService =
      routeProfile?._tag === "BearerConnectionProfile"
        ? normalizeDirectService(serviceRouteForProfile(routeProfile))
        : undefined;
    const endpointEntry =
      origin === null
        ? undefined
        : findReportedEndpointForRoute({
            origin,
            routeService,
            transport:
              routeProfile?._tag === "BearerConnectionProfile" ? routeProfile.transport : undefined,
            reported,
            represented: representedReportedKeys,
          });
    const endpoint = endpointEntry?.endpoint;
    // The server reports its configured Remote Access addresses even when
    // unreachable. Once it stops reporting one, only a manual route survives.
    if (
      input.reconcileRemoteRoutes &&
      isLearned(route) &&
      routeProfile?._tag === "BearerConnectionProfile" &&
      routeProfile.transport === "remote" &&
      endpoint === undefined
    ) {
      continue;
    }
    const candidate =
      endpoint === undefined
        ? route
        : withRouteMetadata(route, {
            ...(endpoint.kind === undefined ? {} : { tailscale: endpoint.kind === "tailnet" }),
            ...(knownHostKeyFingerprint === undefined
              ? {}
              : { hostKeyFingerprint: knownHostKeyFingerprint }),
            ...(endpoint.kind === undefined ? {} : { transport: endpoint.kind }),
            ...(endpoint.tlsTrust === undefined ? {} : { tlsTrust: endpoint.tlsTrust }),
            ...(endpoint.service === undefined ? {} : { service: endpoint.service }),
          });
    if (isLearned(candidate)) {
      const candidateProfile = Option.getOrNull(candidate.profile);
      const tailscale =
        endpoint?.kind === "tailnet" ||
        (candidateProfile?._tag === "BearerConnectionProfile" &&
          candidateProfile.network === "tailscale");
      if (sendsTokenInClear(saved, candidate, tailscale)) continue;
      const key = discoveredRouteKey(candidate);
      if (key !== null) {
        if (keptLearnedRoutes.has(key)) continue;
        keptLearnedRoutes.add(key);
      }
    }
    if (endpointEntry !== undefined) representedReportedKeys.add(endpointEntry.key);
    kept.push(candidate);
  }
  let next: ReadonlyArray<ConnectionRoute> = kept;
  for (const [reportedKey, endpoint] of reported) {
    const url = endpoint.url;
    const origin = url.origin;
    if (representedReportedKeys.has(reportedKey)) continue;
    const discoveredKey = discoveredEndpointKey(
      origin,
      authorization,
      sharedCredential,
      endpoint.service,
    );
    if (keptLearnedRoutes.has(discoveredKey)) continue;
    if (
      url.protocol === "http:" &&
      sharedCredential !== undefined &&
      !tailscaleOrigins.has(url.origin) &&
      !tokenAllowsPlainHttp(next, sharedCredential)
    ) {
      continue;
    }
    const httpBaseUrl = `${url.origin}/`;
    const connectionId = learnedConnectionId(
      entry.target.environmentId,
      url.origin,
      sharedCredential,
      endpoint.service,
    );
    next = insertRoute(next, {
      target: new BearerConnectionTarget({
        environmentId: entry.target.environmentId,
        label: entry.target.label,
        connectionId,
      }),
      profile: Option.some(
        new BearerConnectionProfile({
          connectionId,
          environmentId: entry.target.environmentId,
          label: entry.target.label,
          httpBaseUrl,
          wsBaseUrl: `${url.protocol === "https:" ? "wss:" : "ws:"}//${url.host}/`,
          learned: true,
          ...(authorization === undefined ? {} : { authorization }),
          ...(tailscaleOrigins.has(origin) ? { network: "tailscale" as const } : {}),
          ...(knownHostKeyFingerprint === undefined
            ? {}
            : { hostKeyFingerprint: knownHostKeyFingerprint }),
          ...(endpoint.tlsTrust === undefined ? {} : { tlsTrust: endpoint.tlsTrust }),
          ...(isTransportKind(endpoint.kind) ? { transport: endpoint.kind } : {}),
          ...(endpoint.service?.serviceName === undefined
            ? {}
            : { serviceName: endpoint.service.serviceName }),
          ...(endpoint.service?.serviceType === undefined
            ? {}
            : { serviceType: endpoint.service.serviceType }),
          ...(endpoint.service?.serviceDomain === undefined
            ? {}
            : { serviceDomain: endpoint.service.serviceDomain }),
          ...(endpoint.service?.serviceInterface === undefined
            ? {}
            : { serviceInterface: endpoint.service.serviceInterface }),
          ...(endpoint.service?.connectAddress === undefined
            ? {}
            : { connectAddress: endpoint.service.connectAddress }),
        }),
      ),
    });
    keptLearnedRoutes.add(discoveredKey);
    representedReportedKeys.add(reportedKey);
  }
  const signature = (routes: ReadonlyArray<ConnectionRoute>) =>
    routes
      .map((route) => {
        const profile = Option.getOrNull(route.profile);
        return [
          connectionRouteId(route.target),
          routeHttpBaseUrl(route) ?? "",
          connectionRouteKind(route),
          credentialIdForRoute(route),
          profile?._tag === "BearerConnectionProfile"
            ? `${profile.authorization ?? ""}/${profile.network ?? ""}/${profile.transport ?? ""}/${profile.hostKeyFingerprint ?? ""}/${resolveRouteTlsTrust(profile) ?? ""}/${directServiceKey(serviceRouteForProfile(profile)) ?? ""}`
            : "",
        ].join("\u0000");
      })
      .join("\n");
  if (next.length === 0) return null;
  return signature(saved) === signature(next) ? null : next;
}

function discoveredEndpointKey(
  origin: string,
  authorization: "t3-connect" | undefined,
  sharedCredential: string | undefined,
  service?: DirectServiceRoute,
): string {
  return [
    origin,
    authorization ?? "",
    sharedCredential ?? "",
    directServiceKey(service) ?? "",
  ].join("\u0000");
}

function discoveredRouteKey(route: ConnectionRoute): string | null {
  if (route.target._tag !== "BearerConnectionTarget") return null;
  const profile = Option.getOrNull(route.profile);
  if (profile?._tag !== "BearerConnectionProfile") return null;
  const origin = parseRouteOrigin(route);
  if (origin === null) return null;
  const service = normalizeDirectService(serviceRouteForProfile(profile));
  if (profile.authorization === "t3-connect") {
    return discoveredEndpointKey(origin, "t3-connect", undefined, service);
  }
  return discoveredEndpointKey(origin, undefined, credentialIdForRoute(route), service);
}

function parseReportedEndpointUrl(value: string): URL | null {
  try {
    const url = new URL(value);
    if (
      (url.protocol !== "http:" && url.protocol !== "https:") ||
      url.username.length > 0 ||
      url.password.length > 0 ||
      url.pathname !== "/" ||
      url.search.length > 0 ||
      url.hash.length > 0
    ) {
      return null;
    }
    return url;
  } catch {
    return null;
  }
}

function parseRouteOrigin(route: ConnectionRoute): string | null {
  const httpBaseUrl = routeHttpBaseUrl(route);
  if (httpBaseUrl === null) return null;
  return parseReportedEndpointUrl(httpBaseUrl)?.origin ?? null;
}

interface ReportedRouteEndpoint {
  readonly url: URL;
  readonly kind?: ServerDirectEndpointKind;
  readonly tlsTrust?: DirectTlsTrust;
  readonly service?: DirectServiceRoute;
}

function normalizeDirectService(
  service: DirectServiceRoute | undefined,
): DirectServiceRoute | undefined {
  if (service === undefined) return undefined;
  const serviceName = service.serviceName?.trim();
  const serviceType = service.serviceType?.trim();
  const serviceDomain = service.serviceDomain?.trim();
  const rawInterface = service.serviceInterface?.trim();
  const serviceInterface =
    rawInterface === undefined || rawInterface.length === 0 ? undefined : rawInterface;
  if (
    serviceInterface !== undefined &&
    (serviceInterface.length > 64 || /[^A-Za-z0-9_.:-]/u.test(serviceInterface))
  ) {
    return undefined;
  }
  const connectAddress = normalizeConnectAddress(service.connectAddress);
  if (connectAddress === null) return undefined;
  if (!serviceName && !serviceType && !serviceDomain && !serviceInterface && !connectAddress) {
    return undefined;
  }
  return {
    ...(serviceName ? { serviceName } : {}),
    ...(serviceType ? { serviceType } : {}),
    ...(serviceDomain ? { serviceDomain } : {}),
    ...(serviceInterface ? { serviceInterface } : {}),
    ...(connectAddress ? { connectAddress } : {}),
  };
}

const IPV4_LITERAL_PATTERN = /^(?:\d{1,3}\.){3}\d{1,3}$/u;
const IPV6_LITERAL_PATTERN = /^[\da-f:.]+$/iu;
const CONNECT_SCOPE_PATTERN = /^[A-Za-z0-9_.:-]{1,64}$/u;
const CONNECT_HOST_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/u;

function isIpv4Literal(value: string): boolean {
  if (!IPV4_LITERAL_PATTERN.test(value)) return false;
  return value.split(".").every((part) => {
    const parsed = Number.parseInt(part, 10);
    return parsed >= 0 && parsed <= 255 && String(parsed) === part;
  });
}

function isIpv6Literal(value: string): boolean {
  if (!value.includes(":") || !IPV6_LITERAL_PATTERN.test(value)) return false;
  try {
    return new URL(`http://[${value}]/`).hostname.length > 0;
  } catch {
    return false;
  }
}

/**
 * Validates the address a direct transport dials while the route URL keeps
 * its advertised hostname. Returns `undefined` for an absent/blank value and
 * `null` for an invalid one.
 */
export function normalizeConnectAddress(value: string | undefined): string | undefined | null {
  if (value === undefined) return undefined;
  const trimmed = value.trim();
  if (trimmed.length === 0) return undefined;
  if (trimmed.length > 253 || /[\s/?#@]/u.test(trimmed)) return null;
  const percent = trimmed.indexOf("%");
  const host = percent === -1 ? trimmed : trimmed.slice(0, percent);
  const scope = percent === -1 ? undefined : trimmed.slice(percent + 1);
  if (percent !== -1 && (scope === undefined || !CONNECT_SCOPE_PATTERN.test(scope))) return null;
  if (host.length === 0) return null;
  if (isIpv6Literal(host)) {
    const normalized = host.toLowerCase();
    return scope === undefined ? normalized : `${normalized}%${scope.toLowerCase()}`;
  }
  if (scope !== undefined) return null;
  if (isIpv4Literal(host)) return host;
  if (!CONNECT_HOST_PATTERN.test(host) || host.includes("..")) return null;
  return host.toLowerCase();
}

export function directServiceKey(service: DirectServiceRoute | undefined): string | null {
  const normalized = normalizeDirectService(service);
  if (normalized === undefined) return null;
  return JSON.stringify([
    normalized.serviceName ?? null,
    normalized.serviceType ?? null,
    normalized.serviceDomain ?? null,
    normalized.serviceInterface ?? null,
    normalized.connectAddress ?? null,
  ]);
}

function reportedRouteKey(origin: string, service: DirectServiceRoute | undefined): string {
  const serviceKey = directServiceKey(service);
  return serviceKey === null ? origin : `${origin}\u0000${serviceKey}`;
}

function findReportedEndpointForRoute(input: {
  readonly origin: string;
  readonly routeService: DirectServiceRoute | undefined;
  readonly transport: BearerConnectionProfile["transport"] | undefined;
  readonly reported: ReadonlyMap<string, ReportedRouteEndpoint>;
  readonly represented: ReadonlySet<string>;
}): { readonly key: string; readonly endpoint: ReportedRouteEndpoint } | undefined {
  if (input.routeService !== undefined) {
    const exactKey = reportedRouteKey(input.origin, input.routeService);
    const exact = input.reported.get(exactKey);
    if (exact !== undefined && !input.represented.has(exactKey)) {
      return { key: exactKey, endpoint: exact };
    }
    const generic = input.reported.get(input.origin);
    if (generic !== undefined && !input.represented.has(input.origin)) {
      return { key: input.origin, endpoint: generic };
    }
    const sameTransport = [...input.reported.entries()].find(
      ([key, endpoint]) =>
        !input.represented.has(key) &&
        endpoint.url.origin === input.origin &&
        endpoint.service !== undefined &&
        input.transport !== undefined &&
        endpoint.kind === input.transport,
    );
    return sameTransport === undefined
      ? undefined
      : { key: sameTransport[0], endpoint: sameTransport[1] };
  }

  const generic = input.reported.get(input.origin);
  if (generic !== undefined && !input.represented.has(input.origin)) {
    return { key: input.origin, endpoint: generic };
  }
  const candidates = [...input.reported.entries()].filter(
    ([key, endpoint]) =>
      !input.represented.has(key) &&
      endpoint.url.origin === input.origin &&
      endpoint.service !== undefined,
  );
  const selected =
    candidates.find(([, endpoint]) =>
      input.transport === undefined ? false : endpoint.kind === input.transport,
    ) ?? candidates[0];
  return selected === undefined ? undefined : { key: selected[0], endpoint: selected[1] };
}

// A paired token goes to a plain HTTP address outside the tailnet only when
// it was paired that way, so a token paired over HTTPS, loopback, or the
// tailnet keeps to the transports it was issued for.
function tokenAllowsPlainHttp(
  routes: ReadonlyArray<ConnectionRoute>,
  credentialId: string,
): boolean {
  const credentialRoute =
    routes.find((route) => !isLearned(route) && credentialIdForRoute(route) === credentialId) ??
    routes.find((route) => credentialIdForRoute(route) === credentialId);
  return (
    credentialRoute !== undefined &&
    routeHttpBaseUrl(credentialRoute)?.startsWith("http:") === true &&
    (connectionRouteKind(credentialRoute) === "lan" ||
      connectionRouteKind(credentialRoute) === "public")
  );
}

/**
 * Whether connecting over `route` would send a paired token over plain HTTP
 * that it wasn't paired over. Checked against the token the route borrows,
 * so a route learned before this rule existed is refused too.
 */
export function sendsTokenInClear(
  routes: ReadonlyArray<ConnectionRoute>,
  route: ConnectionRoute,
  tailscale?: boolean,
): boolean {
  const profile = Option.getOrNull(route.profile);
  if (profile?._tag !== "BearerConnectionProfile" || profile.authorization === "t3-connect") {
    return false;
  }
  if ((tailscale ?? profile.network === "tailscale") || !profile.httpBaseUrl.startsWith("http:")) {
    return false;
  }
  if (!isLearned(route)) return false;
  return !tokenAllowsPlainHttp(routes, credentialIdForRoute(route));
}

/** Routes a connect may use: none sends a paired token over plain HTTP it wasn't paired over. */
export function usableRoutes(entry: ConnectionCatalogEntry): ReadonlyArray<ConnectionRoute> {
  const routes = connectionRoutes(entry);
  return routes.filter((route) => !sendsTokenInClear(routes, route));
}

export interface ReportedEndpoint {
  readonly httpBaseUrl: string;
  readonly kind?: ServerDirectEndpointKind;
  readonly hostKeyFingerprint?: string;
  readonly tlsTrust?: DirectTlsTrust;
  readonly service?: DirectServiceRoute;
}

function isTransportKind(
  kind: string | undefined,
): kind is NonNullable<BearerConnectionProfile["transport"]> {
  return (
    kind === "lan" || kind === "usb" || kind === "awdl" || kind === "tailnet" || kind === "remote"
  );
}

function withRouteMetadata(
  route: ConnectionRoute,
  metadata: {
    readonly tailscale?: boolean;
    readonly hostKeyFingerprint?: string;
    readonly transport?: string | undefined;
    readonly tlsTrust?: DirectTlsTrust;
    readonly service?: DirectServiceRoute;
  },
): ConnectionRoute {
  const profile = Option.getOrNull(route.profile);
  if (profile?._tag !== "BearerConnectionProfile") return route;
  const {
    network: _previousNetwork,
    transport: _previousTransport,
    hostKeyFingerprint: _previousHostKeyFingerprint,
    tlsTrust: _previousTlsTrust,
    serviceName: previousServiceName,
    serviceType: previousServiceType,
    serviceDomain: previousServiceDomain,
    serviceInterface: previousServiceInterface,
    connectAddress: previousConnectAddress,
    ...base
  } = profile;
  const tailscale =
    metadata.tailscale === undefined ? profile.network === "tailscale" : metadata.tailscale;
  const hostKeyFingerprint =
    profile.hostKeyFingerprint ??
    (profile.learned === true ? metadata.hostKeyFingerprint : undefined);
  const transport = isTransportKind(metadata.transport) ? metadata.transport : profile.transport;
  const tlsTrust = metadata.tlsTrust ?? profile.tlsTrust;
  const service = normalizeDirectService(metadata.service) ?? {
    ...(previousServiceName === undefined ? {} : { serviceName: previousServiceName }),
    ...(previousServiceType === undefined ? {} : { serviceType: previousServiceType }),
    ...(previousServiceDomain === undefined ? {} : { serviceDomain: previousServiceDomain }),
    ...(previousServiceInterface === undefined
      ? {}
      : { serviceInterface: previousServiceInterface }),
    ...(previousConnectAddress === undefined ? {} : { connectAddress: previousConnectAddress }),
  };
  const normalizedService =
    service.serviceName === undefined &&
    service.serviceType === undefined &&
    service.serviceDomain === undefined &&
    service.serviceInterface === undefined &&
    service.connectAddress === undefined
      ? undefined
      : service;
  const origin = hostKeyFingerprint === undefined ? null : parseRouteOrigin(route);
  const connectionId =
    profile.learned === true && origin !== null && hostKeyFingerprint !== undefined
      ? learnedConnectionId(
          profile.environmentId,
          origin,
          profile.authorization === "t3-connect"
            ? undefined
            : hostCredentialConnectionId(profile.environmentId, hostKeyFingerprint),
          normalizedService,
        )
      : profile.connectionId;
  return {
    target:
      route.target._tag === "BearerConnectionTarget" && route.target.connectionId !== connectionId
        ? new BearerConnectionTarget({ ...route.target, connectionId })
        : route.target,
    profile: Option.some(
      new BearerConnectionProfile({
        ...base,
        connectionId,
        ...(tailscale ? { network: "tailscale" as const } : {}),
        ...(hostKeyFingerprint === undefined ? {} : { hostKeyFingerprint }),
        ...(tlsTrust === undefined ? {} : { tlsTrust }),
        ...(transport === undefined ? {} : { transport }),
        ...(normalizedService?.serviceName === undefined
          ? {}
          : { serviceName: normalizedService.serviceName }),
        ...(normalizedService?.serviceType === undefined
          ? {}
          : { serviceType: normalizedService.serviceType }),
        ...(normalizedService?.serviceDomain === undefined
          ? {}
          : { serviceDomain: normalizedService.serviceDomain }),
        ...(normalizedService?.serviceInterface === undefined
          ? {}
          : { serviceInterface: normalizedService.serviceInterface }),
        ...(normalizedService?.connectAddress === undefined
          ? {}
          : { connectAddress: normalizedService.connectAddress }),
      }),
    ),
  };
}

function learnedConnectionId(
  environmentId: string,
  origin: string,
  sharedCredential: string | undefined,
  service?: DirectServiceRoute,
): string {
  const serviceKey = directServiceKey(service);
  const route = `learned:${environmentId}:${origin}${
    serviceKey === null ? "" : `#svc=${encodeURIComponent(serviceKey)}`
  }`;
  return sharedCredential === undefined ? route : `${route}@${sharedCredential}`;
}

export function credentialConnectionId(connectionId: string): string {
  const at = connectionId.lastIndexOf("@");
  if (at === -1) return connectionId;
  const suffix = connectionId.slice(at + 1);
  if (connectionId.startsWith("learned:")) return suffix;
  return connectionId.startsWith("bearer:") && suffix.startsWith("host:") ? suffix : connectionId;
}

export function isLearned(route: ConnectionRoute): boolean {
  const profile = Option.getOrNull(route.profile);
  return profile?._tag === "BearerConnectionProfile" && profile.learned === true;
}

export function rememberRouteTlsTrust(
  routes: ReadonlyArray<ConnectionRoute>,
  routeId: string,
  tlsTrust: DirectTlsTrust,
): ReadonlyArray<ConnectionRoute> {
  return routes.map((route) =>
    connectionRouteId(route.target) === routeId ? withRouteMetadata(route, { tlsTrust }) : route,
  );
}

/**
 * The route whose address the user typed, and can change. One found through another route borrows
 * that route's sign-in, and T3 Connect keeps its own routes current.
 */
export const typedAddressRoute = (entry: ConnectionCatalogEntry): ConnectionRoute | undefined =>
  connectionRoutes(entry).find(
    (route) => route.target._tag === "BearerConnectionTarget" && !isLearned(route),
  );

/** Whether a route's address can be changed here. T3 Connect keeps the ones it knows current. */
export function canEditRouteAddress(entry: ConnectionCatalogEntry, routeId: string): boolean {
  const typed = typedAddressRoute(entry);
  return (
    typed !== undefined && !hasRelayRoute(entry) && connectionRouteId(typed.target) === routeId
  );
}

export function isRelayLearnedRoute(route: ConnectionRoute): boolean {
  const profile = Option.getOrNull(route.profile);
  return (
    profile?._tag === "BearerConnectionProfile" &&
    profile.learned === true &&
    profile.authorization === "t3-connect"
  );
}

/** A route that signs in through T3 Connect, so a code minted over it belongs to that account. */
export function signsInThroughConnect(route: ConnectionRoute | undefined): boolean {
  return (
    route !== undefined &&
    (route.target._tag === "RelayConnectionTarget" || isRelayLearnedRoute(route))
  );
}

export function isPairedOverConnect(route: ConnectionRoute): boolean {
  const profile = Option.getOrNull(route.profile);
  return profile?._tag === "BearerConnectionProfile" && profile.pairedOver === "t3-connect";
}

/**
 * What a T3 Connect sign-out leaves: no Connect route, nothing learned through it, and no
 * address paired with a code minted over it, so the next account inherits none of them.
 */
export function routesAfterSignOut(
  routes: ReadonlyArray<ConnectionRoute>,
): ReadonlyArray<ConnectionRoute> {
  return routes
    .filter((route) => route.target._tag === "RelayConnectionTarget" || isPairedOverConnect(route))
    .reduce(
      (remaining, route) => routesAfterRemoving(remaining, connectionRouteId(route.target)),
      routes,
    );
}

/**
 * A learned route borrows the credential of the route it was learned over, so
 * it cannot outlive that route: removing T3 Connect also removes routes learned
 * through it, and removing a paired address removes routes that borrow its
 * token.
 */
export function routesAfterRemoving(
  routes: ReadonlyArray<ConnectionRoute>,
  removedId: string,
): ReadonlyArray<ConnectionRoute> {
  const removed = routes.find((route) => connectionRouteId(route.target) === removedId);
  if (removed === undefined) return routes;
  const remaining = routes.filter((route) => route !== removed);
  const retainedCredentials = new Set(
    remaining.filter((route) => !isLearned(route)).map((route) => credentialIdForRoute(route)),
  );
  return remaining.filter((route) => {
    if (!isLearned(route)) return true;
    if (isRelayLearnedRoute(route)) {
      return removed.target._tag !== "RelayConnectionTarget";
    }
    return retainedCredentials.has(credentialIdForRoute(route));
  });
}

/**
 * A route is offered for removal only when removing it leaves a route behind.
 * A learned route would be learned again, and the last route a learned route
 * borrows from would take the whole environment with it.
 */
export function canRemoveRoute(
  routes: ReadonlyArray<ConnectionRoute>,
  route: ConnectionRoute,
): boolean {
  return (
    !isLearned(route) && routesAfterRemoving(routes, connectionRouteId(route.target)).length > 0
  );
}

/**
 * A dragged route order shows until the saved routes catch up with it. It is
 * stale, and returns null, once the saved order matches it or the saved routes
 * are no longer the same set: kept any longer, it would hide a route added
 * later whenever the count happened to match again.
 */
export function pendingRouteOrder(
  pending: ReadonlyArray<string> | null,
  savedIds: ReadonlyArray<string>,
): ReadonlyArray<string> | null {
  if (pending === null || pending.length !== savedIds.length) return null;
  const saved = new Set(savedIds);
  if (!pending.every((id) => saved.has(id))) return null;
  return pending.some((id, index) => id !== savedIds[index]) ? pending : null;
}

/** Whether a T3 Connect sign-out removes the whole environment. */
export function removedWithRelay(entry: ConnectionCatalogEntry): boolean {
  return routesAfterSignOut(connectionRoutes(entry)).length === 0;
}

export function sshTargetKey(target: DesktopSshEnvironmentTarget): string {
  return JSON.stringify([target.alias, target.hostname, target.username, target.port]);
}
