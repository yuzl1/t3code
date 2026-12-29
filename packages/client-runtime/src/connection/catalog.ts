import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { DesktopSshEnvironmentTargetSchema } from "@t3tools/contracts/ipc";
import type { DirectTlsTrust } from "@t3tools/contracts/server";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";

import {
  BearerConnectionTarget,
  PrimaryConnectionTarget,
  RelayConnectionTarget,
  SshConnectionTarget,
  type ConnectionTarget,
} from "./model.ts";

const ConnectionProfileBase = {
  connectionId: Schema.String,
  environmentId: EnvironmentId,
  label: Schema.String,
};

export class BearerConnectionProfile extends Schema.TaggedClass<BearerConnectionProfile>()(
  "BearerConnectionProfile",
  {
    ...ConnectionProfileBase,
    httpBaseUrl: Schema.String,
    wsBaseUrl: Schema.String,
    learned: Schema.optionalKey(Schema.Literal(true)),
    authorization: Schema.optionalKey(Schema.Literal("t3-connect")),
    /**
     * "tailscale" on a learned route the server found on its Tailscale
     * interface. A bare 100.64.0.0/10 address could belong to any VPN.
     */
    network: Schema.optionalKey(Schema.Literal("tailscale")),
    /**
     * SHA-256 of the host's persisted P-256 transport public key. All routes
     * for one paired host share this identity even when their addresses change.
     */
    hostKeyFingerprint: Schema.optionalKey(Schema.String),
    /** TLS authentication for this route; absent on profiles saved before direct TLS. */
    tlsTrust: Schema.optionalKey(Schema.Literals(["pinned-host", "system-ca"])),
    /** How this route reaches the host; absent on routes saved before discovery. */
    transport: Schema.optionalKey(Schema.Literals(["lan", "usb", "awdl", "tailnet", "remote"])),
    /** Bonjour instance and interface that selected this route. All optional for old catalogs. */
    serviceName: Schema.optionalKey(Schema.String),
    serviceType: Schema.optionalKey(Schema.String),
    serviceDomain: Schema.optionalKey(Schema.String),
    serviceInterface: Schema.optionalKey(Schema.String),
    /** Address actually dialed for a discovered route, independent of the advertised hostname. */
    connectAddress: Schema.optionalKey(Schema.String),
    /**
     * Paired with a code minted over T3 Connect. The session is the host's own, but this device
     * holds it for the signed-in account, so signing out or switching accounts removes it.
     */
    pairedOver: Schema.optionalKey(Schema.Literal("t3-connect")),
  },
) {}

export class SshConnectionProfile extends Schema.TaggedClass<SshConnectionProfile>()(
  "SshConnectionProfile",
  {
    ...ConnectionProfileBase,
    target: DesktopSshEnvironmentTargetSchema,
  },
) {}

export const ConnectionProfile = Schema.Union([BearerConnectionProfile, SshConnectionProfile]);
export type ConnectionProfile = typeof ConnectionProfile.Type;

export interface ConnectionRoute {
  readonly target: ConnectionTarget;
  readonly profile: Option.Option<ConnectionProfile>;
}

export interface ConnectionCatalogEntry {
  readonly target: ConnectionTarget;
  readonly profile: Option.Option<ConnectionProfile>;
  readonly alternateRoutes?: ReadonlyArray<ConnectionRoute>;
  readonly enabled: boolean;
  readonly pinned?: boolean;
  readonly unsupportedReason?: string;
  readonly serverUpdateRequired?: boolean;
}

export function resolveRouteTlsTrust(profile: BearerConnectionProfile): DirectTlsTrust | undefined {
  if (profile.tlsTrust !== undefined) return profile.tlsTrust;
  // Remote Access can point at either a CA-signed proxy or the host's pinned
  // TLS listener, so an unstated policy stays unresolved until a connection
  // proves which one the address uses.
  if (profile.transport === "remote") return undefined;
  if (profile.hostKeyFingerprint !== undefined && profile.httpBaseUrl.startsWith("https:")) {
    return "pinned-host";
  }
  return undefined;
}

export function resolveDirectTlsTrustCandidates(input: {
  readonly hostKeyFingerprint?: string;
  readonly tlsTrust?: DirectTlsTrust;
}): ReadonlyArray<DirectTlsTrust> {
  if (input.tlsTrust !== undefined) return [input.tlsTrust];
  if (input.hostKeyFingerprint === undefined) return ["system-ca"];
  return ["system-ca", "pinned-host"];
}

export function resolveRouteTlsTrustCandidates(
  profile: BearerConnectionProfile,
): ReadonlyArray<DirectTlsTrust> {
  return resolveDirectTlsTrustCandidates(profile);
}

export function serviceRouteForProfile(
  profile: Pick<
    BearerConnectionProfile,
    "serviceName" | "serviceType" | "serviceDomain" | "serviceInterface" | "connectAddress"
  >,
) {
  if (
    profile.serviceName === undefined &&
    profile.serviceType === undefined &&
    profile.serviceDomain === undefined &&
    profile.serviceInterface === undefined &&
    profile.connectAddress === undefined
  ) {
    return undefined;
  }
  return {
    ...(profile.serviceName === undefined ? {} : { serviceName: profile.serviceName }),
    ...(profile.serviceType === undefined ? {} : { serviceType: profile.serviceType }),
    ...(profile.serviceDomain === undefined ? {} : { serviceDomain: profile.serviceDomain }),
    ...(profile.serviceInterface === undefined
      ? {}
      : { serviceInterface: profile.serviceInterface }),
    ...(profile.connectAddress === undefined ? {} : { connectAddress: profile.connectAddress }),
  };
}

export class BearerConnectionCredential extends Schema.TaggedClass<BearerConnectionCredential>()(
  "BearerConnectionCredential",
  {
    token: Schema.String,
  },
) {}

/** A token bound to this device's DPoP key, which the host renews while the device uses it. */
export class DpopConnectionCredential extends Schema.TaggedClass<DpopConnectionCredential>()(
  "DpopConnectionCredential",
  {
    accessToken: Schema.String,
    expiresAtEpochMs: Schema.Number,
  },
) {}

export const ConnectionCredential = Schema.Union([
  BearerConnectionCredential,
  DpopConnectionCredential,
]);
export type ConnectionCredential = typeof ConnectionCredential.Type;

export class PrimaryConnectionRegistration extends Schema.TaggedClass<PrimaryConnectionRegistration>()(
  "PrimaryConnectionRegistration",
  {
    target: PrimaryConnectionTarget,
  },
) {}

export class RelayConnectionRegistration extends Schema.TaggedClass<RelayConnectionRegistration>()(
  "RelayConnectionRegistration",
  {
    target: RelayConnectionTarget,
  },
) {}

export class BearerConnectionRegistration extends Schema.TaggedClass<BearerConnectionRegistration>()(
  "BearerConnectionRegistration",
  {
    target: BearerConnectionTarget,
    profile: BearerConnectionProfile,
    credential: ConnectionCredential,
  },
) {}

export class SshConnectionRegistration extends Schema.TaggedClass<SshConnectionRegistration>()(
  "SshConnectionRegistration",
  {
    target: SshConnectionTarget,
    profile: SshConnectionProfile,
    /** The token from pairing over SSH, which later connects reuse. */
    credential: BearerConnectionCredential,
  },
) {}

export const ConnectionRegistration = Schema.Union([
  RelayConnectionRegistration,
  BearerConnectionRegistration,
  SshConnectionRegistration,
]);
export type ConnectionRegistration = typeof ConnectionRegistration.Type;

/**
 * The primary stays on same-origin cookie auth
 * (`PrimaryConnectionRegistration`); secondary local backends live on a
 * separate loopback origin and authenticate with a bearer token minted from
 * their bootstrap credential (`BearerConnectionRegistration`).
 */
export const PlatformConnectionRegistration = Schema.Union([
  PrimaryConnectionRegistration,
  BearerConnectionRegistration,
]);
export type PlatformConnectionRegistration = typeof PlatformConnectionRegistration.Type;

export function connectionRegistrationCatalogEntry(
  registration: ConnectionRegistration | PrimaryConnectionRegistration,
): ConnectionCatalogEntry {
  switch (registration._tag) {
    case "PrimaryConnectionRegistration":
    case "RelayConnectionRegistration":
      return {
        target: registration.target,
        profile: Option.none(),
        enabled: true,
      };
    case "BearerConnectionRegistration":
    case "SshConnectionRegistration":
      return {
        target: registration.target,
        profile: Option.some(registration.profile),
        enabled: true,
      };
  }
}
