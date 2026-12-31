import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { describe, expect, it } from "@effect/vitest";
import * as Option from "effect/Option";
import { mSource } from "gt-i18n";
import type { M } from "gt-i18n";

import {
  BearerConnectionProfile,
  type ConnectionCatalogEntry,
  type ConnectionRoute,
  resolveRouteTlsTrust,
  resolveRouteTlsTrustCandidates,
} from "./catalog.ts";
import { pullRequestRoutingConnectionKey } from "./pullRequestRoutingPermissions.ts";
import { BearerConnectionTarget, RelayConnectionTarget } from "./model.ts";
import {
  bearerConnectionId,
  canEditRouteAddress,
  connectionIdHostKeyFingerprint,
  connectionRouteId,
  connectionRouteKind,
  connectionRouteLabelText,
  credentialConnectionId,
  credentialIdForRoute,
  directServiceKey,
  entryWithRoutes,
  hostCredentialConnectionId,
  insertRoute,
  isDirectUploadConnection,
  mergeLearnedRoutes,
  mergeVerifiedDiscoveredRoutes,
  normalizeConnectAddress,
  rememberRouteTlsTrust,
  routeEntry,
  routeKeepsItsHost,
  routesAfterRemoving,
  routeWithInheritedHostKey,
  sendsTokenInClear,
  upsertRoute,
  usableRoutes,
} from "./routes.ts";

const ENVIRONMENT_ID = EnvironmentId.make("environment-1");

function direct(id: string, httpBaseUrl: string): ConnectionRoute {
  return {
    target: new BearerConnectionTarget({
      environmentId: ENVIRONMENT_ID,
      label: "Desk",
      connectionId: id,
    }),
    profile: Option.some(
      new BearerConnectionProfile({
        connectionId: id,
        environmentId: ENVIRONMENT_ID,
        label: "Desk",
        httpBaseUrl,
        wsBaseUrl: httpBaseUrl.replace(/^http/, "ws"),
      }),
    ),
  };
}

const RELAY: ConnectionRoute = {
  target: new RelayConnectionTarget({ environmentId: ENVIRONMENT_ID, label: "Desk" }),
  profile: Option.none(),
};
const LAN = direct("lan", "http://192.168.1.10:3773/");
const TAILNET = direct("tailnet", "https://desk.tail1234.ts.net/");
const PUBLIC = direct("public", "https://desk.example.com/");
const HOST_KEY = "sha256-host-key";
const OTHER_HOST_KEY = "sha256-other-host-key";

function learned(id: string, httpBaseUrl: string): ConnectionRoute {
  const route = direct(id, httpBaseUrl);
  const profile = Option.getOrThrow(route.profile) as BearerConnectionProfile;
  return {
    target: route.target,
    profile: Option.some(new BearerConnectionProfile({ ...profile, learned: true })),
  };
}

function withProfile(
  route: ConnectionRoute,
  update: {
    readonly hostKeyFingerprint?: string;
    readonly transport?: BearerConnectionProfile["transport"];
    readonly tlsTrust?: BearerConnectionProfile["tlsTrust"];
    readonly learned?: true;
    readonly service?: {
      readonly serviceName?: string;
      readonly serviceType?: string;
      readonly serviceDomain?: string;
      readonly serviceInterface?: string;
      readonly connectAddress?: string;
    };
  },
): ConnectionRoute {
  const profile = Option.getOrThrow(route.profile) as BearerConnectionProfile;
  return {
    target: route.target,
    profile: Option.some(
      new BearerConnectionProfile({
        connectionId: profile.connectionId,
        environmentId: profile.environmentId,
        label: profile.label,
        httpBaseUrl: profile.httpBaseUrl,
        wsBaseUrl: profile.wsBaseUrl,
        ...(profile.authorization === undefined ? {} : { authorization: profile.authorization }),
        ...(profile.network === undefined ? {} : { network: profile.network }),
        ...(profile.pairedOver === undefined ? {} : { pairedOver: profile.pairedOver }),
        ...(update.hostKeyFingerprint === undefined
          ? {}
          : { hostKeyFingerprint: update.hostKeyFingerprint }),
        ...(update.transport === undefined ? {} : { transport: update.transport }),
        ...(update.tlsTrust === undefined ? {} : { tlsTrust: update.tlsTrust }),
        ...(update.learned === undefined ? {} : { learned: update.learned }),
        ...(update.service?.serviceName === undefined
          ? {}
          : { serviceName: update.service.serviceName }),
        ...(update.service?.serviceType === undefined
          ? {}
          : { serviceType: update.service.serviceType }),
        ...(update.service?.serviceDomain === undefined
          ? {}
          : { serviceDomain: update.service.serviceDomain }),
        ...(update.service?.serviceInterface === undefined
          ? {}
          : { serviceInterface: update.service.serviceInterface }),
        ...(update.service?.connectAddress === undefined
          ? {}
          : { connectAddress: update.service.connectAddress }),
      }),
    ),
  };
}

describe("connection routes", () => {
  it("knows which addresses reach the same machine on every network", () => {
    const tailnetIp = direct("ts-ip", "http://100.101.102.103:3773/");
    const profile = Option.getOrThrow(tailnetIp.profile) as BearerConnectionProfile;
    const marked = {
      target: tailnetIp.target,
      profile: Option.some(new BearerConnectionProfile({ ...profile, network: "tailscale" })),
    };
    expect(routeKeepsItsHost(PUBLIC)).toBe(false);
    expect(routeKeepsItsHost(withProfile(PUBLIC, { hostKeyFingerprint: HOST_KEY }))).toBe(true);
    expect(routeKeepsItsHost(direct("ts-tls", "https://desk.tail1234.ts.net/"))).toBe(false);
    expect(
      routeKeepsItsHost(
        withProfile(direct("ts-tls", "https://desk.tail1234.ts.net/"), {
          hostKeyFingerprint: HOST_KEY,
        }),
      ),
    ).toBe(true);
    expect(routeKeepsItsHost(direct("lo", "http://127.0.0.1:3773/"))).toBe(true);
    // With Tailscale down, a plain http tailnet address can reach another host:
    // carrier networks use 100.64.0.0/10 too, and nothing proves who answers.
    expect(routeKeepsItsHost(direct("ts", "http://desk.tail1234.ts.net:3773/"))).toBe(false);
    expect(routeKeepsItsHost(marked)).toBe(false);
    expect(routeKeepsItsHost(tailnetIp)).toBe(false);
    expect(routeKeepsItsHost(LAN)).toBe(false);
    expect(routeKeepsItsHost(direct("http", "http://desk.example.com/"))).toBe(false);
    expect(routeKeepsItsHost(RELAY)).toBe(false);
  });

  it("takes large uploads on direct loopback, LAN and Tailscale routes", () => {
    const connection = (route: ConnectionRoute, httpBaseUrl: string) => ({
      target: route.target,
      httpBaseUrl,
    });
    const direct = (httpBaseUrl: string) => isDirectUploadConnection(connection(LAN, httpBaseUrl));
    expect(direct("http://127.0.0.1:3773/")).toBe(true);
    expect(direct("https://desk.tail1234.ts.net/")).toBe(true);
    expect(direct("http://100.101.102.103:3773/")).toBe(true);
    expect(direct("http://192.168.1.10:3773/")).toBe(true);
    expect(direct("http://desk:3773/")).toBe(true);
    expect(direct("https://desk.example.com/")).toBe(false);
    expect(isDirectUploadConnection(connection(LAN, "https://desk.example.com/"), true)).toBe(true);
    // A relay's address says nothing about the path the bytes take.
    expect(isDirectUploadConnection(connection(RELAY, "http://127.0.0.1:3773/"), true)).toBe(false);
    expect(isDirectUploadConnection(null)).toBe(false);
  });

  it("translates the Tailscale HTTPS label", () => {
    const resolve: M = (encodedMsg, options) => {
      const english = mSource(encodedMsg, options);
      return `[${english}]` as typeof english;
    };
    expect(connectionRouteLabelText(TAILNET, resolve)).toBe("[Tailscale HTTPS]");
    expect(
      connectionRouteLabelText(direct("ts", "http://desk.tail1234.ts.net:3773/"), resolve),
    ).toBe("Tailscale");
  });

  it("lets only the typed address be edited, also when it is the first route", () => {
    const entry = entryWithRoutes({ ...LAN, enabled: true } as ConnectionCatalogEntry, [
      LAN,
      learned("tailnet", "https://desk.tail1234.ts.net/"),
    ]);
    expect(canEditRouteAddress(entry, "lan")).toBe(true);
    expect(canEditRouteAddress(entry, "tailnet")).toBe(false);
    expect(canEditRouteAddress(entryWithRoutes(entry, [LAN, RELAY]), "lan")).toBe(false);
  });

  it("places a new route after faster kinds and ahead of T3 Connect", () => {
    expect(insertRoute([RELAY], LAN)).toEqual([LAN, RELAY]);
    expect(insertRoute([LAN, RELAY], TAILNET)).toEqual([LAN, TAILNET, RELAY]);
    expect(insertRoute([TAILNET], LAN)).toEqual([LAN, TAILNET]);
    expect(insertRoute([LAN, TAILNET], RELAY)).toEqual([LAN, TAILNET, RELAY]);
    const nas = direct("nas", "http://nas.lan:3773/");
    expect(insertRoute([TAILNET], nas)).toEqual([nas, TAILNET]);
  });

  it("puts a newly paired route ahead of saved routes of the same kind", () => {
    const pasted = direct("lan-2", "http://192.168.1.11:3773/");
    expect(upsertRoute([LAN, TAILNET], pasted)).toEqual([pasted, LAN, TAILNET]);
  });

  it("maps every route of a pinned host to the same credential", () => {
    const lan = withProfile(LAN, { hostKeyFingerprint: HOST_KEY, transport: "lan" });
    const usb = withProfile(direct("usb", "https://192.168.35.2:7455/"), {
      hostKeyFingerprint: HOST_KEY,
      transport: "usb",
    });
    expect(credentialIdForRoute(lan)).toBe(`host:${ENVIRONMENT_ID}:${HOST_KEY}`);
    expect(credentialIdForRoute(usb)).toBe(credentialIdForRoute(lan));
  });

  it("validates connect addresses and includes transport service metadata in the route key", () => {
    expect(normalizeConnectAddress("FE80::1%AWDL0")).toBe("fe80::1%awdl0");
    expect(normalizeConnectAddress("10.0.0.42")).toBe("10.0.0.42");
    expect(normalizeConnectAddress("10.0.0.42%en0")).toBeNull();
    expect(normalizeConnectAddress("bad host")).toBeNull();
    expect(directServiceKey({ serviceInterface: "en0", connectAddress: "192.168.1.10" })).not.toBe(
      directServiceKey({ serviceInterface: "en0", connectAddress: "192.168.1.11" }),
    );
    expect(directServiceKey({ serviceInterface: "en0" })).not.toBe(
      directServiceKey({ serviceInterface: "en5" }),
    );
    expect(directServiceKey({ connectAddress: "bad host" })).toBeNull();
    expect(directServiceKey({ serviceInterface: "bad interface" })).toBeNull();
  });

  it("keeps Remote Access TLS trust unanswered until a connection proves it", () => {
    const remote = withProfile(PUBLIC, {
      hostKeyFingerprint: HOST_KEY,
      transport: "remote",
    });
    const profile = Option.getOrThrow(remote.profile) as BearerConnectionProfile;
    expect(resolveRouteTlsTrust(profile)).toBeUndefined();
    expect(resolveRouteTlsTrustCandidates(profile)).toEqual(["system-ca", "pinned-host"]);

    const explicit = withProfile(PUBLIC, {
      hostKeyFingerprint: HOST_KEY,
      transport: "remote",
      tlsTrust: "pinned-host",
    });
    expect(
      resolveRouteTlsTrustCandidates(
        Option.getOrThrow(explicit.profile) as BearerConnectionProfile,
      ),
    ).toEqual(["pinned-host"]);

    const systemCa = withProfile(PUBLIC, {
      hostKeyFingerprint: HOST_KEY,
      transport: "remote",
      tlsTrust: "system-ca",
    });
    expect(
      resolveRouteTlsTrustCandidates(
        Option.getOrThrow(systemCa.profile) as BearerConnectionProfile,
      ),
    ).toEqual(["system-ca"]);
  });
});

describe("learned routes", () => {
  const relayOnly: ConnectionCatalogEntry = {
    target: RELAY.target,
    profile: RELAY.profile,
    enabled: true,
  };
  const ids = (routes: ReadonlyArray<ConnectionRoute> | null) =>
    routes?.map((route) => connectionRouteId(route.target)) ?? null;
  const profileOf = (route: ConnectionRoute) => Option.getOrThrow(route.profile);

  it("learns a LAN address over T3 Connect, ahead of it, using the T3 Connect credential", () => {
    const routes = mergeLearnedRoutes({
      entry: relayOnly,
      activeRoute: RELAY,
      reported: [{ httpBaseUrl: "http://192.168.1.10:3773/" }],
      allowInsecure: true,
    });
    expect(ids(routes)).toEqual([`learned:${ENVIRONMENT_ID}:http://192.168.1.10:3773`, "relay"]);
    expect(profileOf(routes![0]!)).toMatchObject({
      learned: true,
      authorization: "t3-connect",
      wsBaseUrl: "ws://192.168.1.10:3773/",
    });
  });

  it("keeps a previously learned LAN address when the server reports a new one", () => {
    const first = mergeLearnedRoutes({
      entry: relayOnly,
      activeRoute: RELAY,
      reported: [{ httpBaseUrl: "http://192.168.1.10:3773/" }],
      allowInsecure: true,
    })!;
    const entry: ConnectionCatalogEntry = {
      ...relayOnly,
      target: first[0]!.target,
      profile: first[0]!.profile,
      alternateRoutes: first.slice(1),
    };
    const moved = mergeLearnedRoutes({
      entry,
      activeRoute: RELAY,
      reported: [{ httpBaseUrl: "http://10.0.0.42:3773/" }],
      allowInsecure: true,
    });
    expect(ids(moved)).toEqual([
      `learned:${ENVIRONMENT_ID}:http://192.168.1.10:3773`,
      `learned:${ENVIRONMENT_ID}:http://10.0.0.42:3773`,
      "relay",
    ]);
  });

  it("leaves user routes alone and does not learn an address already saved", () => {
    const entry: ConnectionCatalogEntry = {
      target: LAN.target,
      profile: LAN.profile,
      alternateRoutes: [RELAY],
      enabled: true,
    };
    expect(
      mergeLearnedRoutes({
        entry,
        activeRoute: RELAY,
        reported: [{ httpBaseUrl: "http://192.168.1.10:3773" }],
        allowInsecure: true,
      }),
    ).toBeNull();
    expect(
      mergeLearnedRoutes({ entry, activeRoute: RELAY, reported: [], allowInsecure: true }),
    ).toBeNull();
  });

  it("borrows the paired token when learned over a bearer route", () => {
    const entry: ConnectionCatalogEntry = {
      ...relayOnly,
      target: LAN.target,
      profile: LAN.profile,
    };
    const routes = mergeLearnedRoutes({
      entry,
      activeRoute: LAN,
      reported: [{ httpBaseUrl: "https://desk.tail1234.ts.net/" }],
      allowInsecure: true,
    })!;
    const learned = routes.find((route) => connectionRouteKind(route) === "tailnet")!;
    expect(profileOf(learned)).not.toHaveProperty("authorization");
    expect(credentialConnectionId(connectionRouteId(learned.target))).toBe("lan");
  });

  it("keeps a token paired over HTTPS off plain HTTP addresses outside the tailnet", () => {
    const entry = entryWithRoutes(relayOnly, [PUBLIC, RELAY]);
    const routes = mergeLearnedRoutes({
      entry,
      activeRoute: PUBLIC,
      reported: [
        { kind: "lan", httpBaseUrl: "http://192.168.1.10:3773/" },
        { kind: "tailnet", httpBaseUrl: "http://100.101.102.103:3773/" },
        { kind: "tailnet", httpBaseUrl: "https://desk.tail1234.ts.net/" },
      ],
      allowInsecure: true,
    });
    expect(ids(routes)).toEqual([
      `learned:${ENVIRONMENT_ID}:http://100.101.102.103:3773@public`,
      `learned:${ENVIRONMENT_ID}:https://desk.tail1234.ts.net@public`,
      "public",
      "relay",
    ]);
  });

  it("drops a stale plain HTTP route borrowing an HTTPS-paired token while another route is active", () => {
    const lanOrigin = "http://10.0.0.42:3773";
    const stale = learned(`learned:${ENVIRONMENT_ID}:${lanOrigin}@public`, `${lanOrigin}/`);
    const entry = entryWithRoutes(relayOnly, [stale, PUBLIC, RELAY]);
    expect(sendsTokenInClear([stale, PUBLIC, RELAY], stale)).toBe(true);
    expect(ids(usableRoutes(entry))).toEqual(["public", "relay"]);
    const routes = mergeLearnedRoutes({
      entry,
      activeRoute: RELAY,
      reported: [{ kind: "lan", httpBaseUrl: `${lanOrigin}/` }],
      allowInsecure: true,
    });
    // The stale route is gone; the address is learned again with T3 Connect's credential.
    expect(ids(routes)).toEqual([`learned:${ENVIRONMENT_ID}:${lanOrigin}`, "public", "relay"]);
    expect(profileOf(routes![0]!)).toMatchObject({ authorization: "t3-connect" });
  });

  it("learns plain HTTP LAN addresses over a token paired over plain HTTP", () => {
    const entry = entryWithRoutes(relayOnly, [LAN, RELAY]);
    const routes = mergeLearnedRoutes({
      entry,
      activeRoute: LAN,
      reported: [{ kind: "lan", httpBaseUrl: "http://10.0.0.42:3773/" }],
      allowInsecure: true,
    });
    expect(ids(routes)).toEqual([
      "lan",
      `learned:${ENVIRONMENT_ID}:http://10.0.0.42:3773@lan`,
      "relay",
    ]);
  });

  it("skips plain HTTP from an HTTPS page and never learns loopback", () => {
    expect(
      mergeLearnedRoutes({
        entry: relayOnly,
        activeRoute: RELAY,
        reported: [
          { httpBaseUrl: "http://192.168.1.10:3773/" },
          { httpBaseUrl: "http://127.0.0.1:3773/" },
        ],
        allowInsecure: false,
      }),
    ).toBeNull();
  });

  it("removes learned routes along with the route whose credential they borrow", () => {
    const overRelay = mergeLearnedRoutes({
      entry: relayOnly,
      activeRoute: RELAY,
      reported: [{ httpBaseUrl: "http://192.168.1.10:3773/" }],
      allowInsecure: true,
    })!;
    expect(routesAfterRemoving(overRelay, "relay")).toEqual([]);

    const paired: ConnectionCatalogEntry = {
      ...relayOnly,
      target: LAN.target,
      profile: LAN.profile,
      alternateRoutes: [RELAY],
    };
    const overLan = mergeLearnedRoutes({
      entry: paired,
      activeRoute: LAN,
      reported: [{ httpBaseUrl: "https://desk.tail1234.ts.net/" }],
      allowInsecure: true,
    })!;
    expect(ids(routesAfterRemoving(overLan, "lan"))).toEqual(["relay"]);
    expect(ids(routesAfterRemoving(overLan, "relay"))).toHaveLength(2);
  });

  it("keeps pull request routing trust when a route is learned", () => {
    const learned = mergeLearnedRoutes({
      entry: relayOnly,
      activeRoute: RELAY,
      reported: [{ httpBaseUrl: "http://192.168.1.10:3773/" }],
      allowInsecure: true,
    })!;
    const withLearned: ConnectionCatalogEntry = {
      ...relayOnly,
      target: learned[0]!.target,
      profile: learned[0]!.profile,
      alternateRoutes: learned.slice(1),
    };
    expect(pullRequestRoutingConnectionKey(withLearned)).toBe(
      pullRequestRoutingConnectionKey(relayOnly),
    );
  });

  it("keeps the T3 Connect credential when learning over a learned T3 Connect route", () => {
    const first = mergeLearnedRoutes({
      entry: relayOnly,
      activeRoute: RELAY,
      reported: [{ httpBaseUrl: "http://192.168.1.10:3773/" }],
      allowInsecure: true,
    })!;
    const learnedLan = first[0]!;
    const entry: ConnectionCatalogEntry = {
      ...relayOnly,
      target: learnedLan.target,
      profile: learnedLan.profile,
      alternateRoutes: first.slice(1),
    };
    const next = mergeLearnedRoutes({
      entry,
      activeRoute: learnedLan,
      reported: [
        { httpBaseUrl: "http://192.168.1.10:3773/" },
        { httpBaseUrl: "https://desk.tail1234.ts.net/" },
      ],
      allowInsecure: true,
    })!;
    for (const route of next.filter((candidate) => connectionRouteKind(candidate) !== "relay")) {
      expect(profileOf(route)).toMatchObject({ authorization: "t3-connect" });
      expect(connectionRouteId(route.target)).not.toContain("@");
    }
  });

  it("updates transport metadata in place instead of duplicating the same origin", () => {
    const secure = "https://192.168.1.10:7455/";
    const paired = entryWithRoutes(relayOnly, [
      withProfile(direct("lan", secure), {
        hostKeyFingerprint: HOST_KEY,
        transport: "lan",
      }),
      RELAY,
    ]);
    const routes = mergeLearnedRoutes({
      entry: paired,
      activeRoute: paired,
      reported: [
        {
          httpBaseUrl: secure,
          kind: "usb",
          hostKeyFingerprint: HOST_KEY,
          tlsTrust: "pinned-host",
        },
      ],
      allowInsecure: true,
    })!;
    expect(ids(routes)).toEqual(["lan", "relay"]);
    expect(profileOf(routes[0]!)).toMatchObject({
      hostKeyFingerprint: HOST_KEY,
      transport: "usb",
      tlsTrust: "pinned-host",
    });
  });

  it("does not let a server-reported fingerprint become a trusted pin", () => {
    const paired = entryWithRoutes(relayOnly, [
      withProfile(direct("lan", "https://192.168.1.10:7455/"), { transport: "lan" }),
      RELAY,
    ]);
    const routes = mergeLearnedRoutes({
      entry: paired,
      activeRoute: paired,
      reported: [
        {
          httpBaseUrl: "https://192.168.1.10:7455/",
          hostKeyFingerprint: HOST_KEY,
        },
        {
          httpBaseUrl: "https://192.168.1.11:7455/",
          hostKeyFingerprint: HOST_KEY,
        },
      ],
      allowInsecure: true,
    })!;
    expect(
      routes
        .filter((route) => route.target._tag === "BearerConnectionTarget")
        .every((route) => !("hostKeyFingerprint" in profileOf(route))),
    ).toBe(true);
  });

  it("keeps an ambiguous Remote Access policy and remembers the policy that connected", () => {
    const paired = entryWithRoutes(relayOnly, [
      withProfile(LAN, { hostKeyFingerprint: HOST_KEY }),
      RELAY,
    ]);
    const routes = mergeLearnedRoutes({
      entry: paired,
      activeRoute: paired,
      reported: [
        {
          httpBaseUrl: "https://desk.example.com/",
          kind: "remote",
          hostKeyFingerprint: HOST_KEY,
        },
      ],
      allowInsecure: true,
    })!;
    const remote = routes.find((route) => connectionRouteKind(route) === "remote")!;
    expect(Option.getOrThrow(remote.profile)).toMatchObject({
      transport: "remote",
      hostKeyFingerprint: HOST_KEY,
    });
    expect("tlsTrust" in (Option.getOrThrow(remote.profile) as BearerConnectionProfile)).toBe(
      false,
    );
    const remembered = rememberRouteTlsTrust(
      routes,
      connectionRouteId(remote.target),
      "pinned-host",
    );
    expect(
      (
        Option.getOrThrow(
          remembered.find(
            (route) => connectionRouteId(route.target) === connectionRouteId(remote.target),
          )!.profile,
        ) as BearerConnectionProfile
      ).tlsTrust,
    ).toBe("pinned-host");
  });

  it("rejects server-reported endpoints that claim a different host key", () => {
    const paired = entryWithRoutes(relayOnly, [
      withProfile(LAN, { hostKeyFingerprint: HOST_KEY }),
      RELAY,
    ]);
    expect(
      mergeLearnedRoutes({
        entry: paired,
        activeRoute: paired,
        reported: [
          {
            httpBaseUrl: "https://192.168.1.11:7455/",
            hostKeyFingerprint: OTHER_HOST_KEY,
          },
        ],
        allowInsecure: true,
      }),
    ).toBeNull();
  });
});

describe("verified discovered routes", () => {
  const paired: ConnectionCatalogEntry = {
    target: withProfile(LAN, {
      hostKeyFingerprint: HOST_KEY,
      transport: "lan",
    }).target,
    profile: withProfile(LAN, {
      hostKeyFingerprint: HOST_KEY,
      transport: "lan",
    }).profile,
    alternateRoutes: [RELAY],
    enabled: true,
  };
  const ids = (routes: ReadonlyArray<ConnectionRoute> | null) =>
    routes?.map((route) => connectionRouteId(route.target)) ?? null;
  const profileOf = (route: ConnectionRoute) => Option.getOrThrow(route.profile);

  it("adds a verified USB endpoint using the paired host credential", () => {
    const routes = mergeVerifiedDiscoveredRoutes({
      entry: paired,
      endpoints: [
        {
          environmentId: ENVIRONMENT_ID,
          httpBaseUrl: "https://192.168.35.2:7455/",
          hostKeyFingerprint: HOST_KEY,
          kind: "usb",
          tlsTrust: "pinned-host",
        },
      ],
    })!;
    expect(ids(routes)).toEqual([
      `learned:${ENVIRONMENT_ID}:https://192.168.35.2:7455@host:${ENVIRONMENT_ID}:${HOST_KEY}`,
      "lan",
      "relay",
    ]);
    expect(profileOf(routes[0]!)).toMatchObject({
      learned: true,
      hostKeyFingerprint: HOST_KEY,
      transport: "usb",
      tlsTrust: "pinned-host",
    });
    expect(credentialConnectionId(connectionRouteId(routes[0]!.target))).toBe(
      `host:${ENVIRONMENT_ID}:${HOST_KEY}`,
    );
  });

  it("keeps existing LAN, USB, AWDL and Remote Access routes in the catalog", () => {
    const entry = entryWithRoutes(paired, [
      withProfile(direct("usb", "https://192.168.35.2:7455/"), {
        hostKeyFingerprint: HOST_KEY,
        transport: "usb",
        learned: true,
      }),
      withProfile(direct("awdl", "https://[fe80::1]:7455/"), {
        hostKeyFingerprint: HOST_KEY,
        transport: "awdl",
        learned: true,
      }),
      withProfile(direct("remote", "https://desk.example.com/"), {
        hostKeyFingerprint: HOST_KEY,
        transport: "remote",
      }),
      RELAY,
    ]);
    const routes = mergeVerifiedDiscoveredRoutes({
      entry,
      endpoints: [
        {
          environmentId: ENVIRONMENT_ID,
          httpBaseUrl: "https://10.0.0.42:7455/",
          hostKeyFingerprint: HOST_KEY,
          kind: "lan",
        },
      ],
    })!;
    expect(ids(routes)).toEqual([
      "usb",
      `learned:${ENVIRONMENT_ID}:https://10.0.0.42:7455@host:${ENVIRONMENT_ID}:${HOST_KEY}`,
      "awdl",
      "remote",
      "relay",
    ]);
    expect(
      routes
        .filter((route) => ["lan", "usb", "awdl", "remote"].includes(connectionRouteKind(route)))
        .every((route) => credentialIdForRoute(route) === `host:${ENVIRONMENT_ID}:${HOST_KEY}`),
    ).toBe(true);
  });

  it("updates a learned LAN route in place when its discovered address changes", () => {
    const original = withProfile(direct("lan", "https://studio-mac.local:7455/"), {
      hostKeyFingerprint: HOST_KEY,
      transport: "lan",
      learned: true,
      service: { serviceInterface: "en0", connectAddress: "192.168.1.10" },
    });
    const entry = entryWithRoutes(paired, [original]);
    const routes = mergeVerifiedDiscoveredRoutes({
      entry,
      endpoints: [
        {
          environmentId: ENVIRONMENT_ID,
          httpBaseUrl: "https://studio-mac.local:7455/",
          hostKeyFingerprint: HOST_KEY,
          kind: "lan",
          tlsTrust: "pinned-host",
          service: { serviceInterface: "en0", connectAddress: "192.168.1.77" },
        },
      ],
    })!;
    expect(routes).toHaveLength(1);
    expect(profileOf(routes[0]!)).toMatchObject({
      hostKeyFingerprint: HOST_KEY,
      transport: "lan",
      serviceInterface: "en0",
      connectAddress: "192.168.1.77",
    });
    expect(routes[0]!.target.environmentId).toBe(ENVIRONMENT_ID);
    expect(credentialIdForRoute(routes[0]!)).toBe(`host:${ENVIRONMENT_ID}:${HOST_KEY}`);
  });

  it("keeps LAN, USB and AWDL paths to one host as distinct routes with one credential", () => {
    const pinnedLan = withProfile(LAN, {
      hostKeyFingerprint: HOST_KEY,
      transport: "lan",
    });
    const routes = mergeVerifiedDiscoveredRoutes({
      entry: entryWithRoutes(paired, [pinnedLan, RELAY]),
      endpoints: [
        {
          environmentId: ENVIRONMENT_ID,
          httpBaseUrl: "https://studio-mac.local:7455/",
          hostKeyFingerprint: HOST_KEY,
          kind: "lan",
          tlsTrust: "pinned-host",
          service: { serviceInterface: "en0", connectAddress: "192.168.1.10" },
        },
        {
          environmentId: ENVIRONMENT_ID,
          httpBaseUrl: "https://studio-mac.local:7455/",
          hostKeyFingerprint: HOST_KEY,
          kind: "usb",
          tlsTrust: "pinned-host",
          service: { serviceInterface: "en5", connectAddress: "169.254.35.2" },
        },
        {
          environmentId: ENVIRONMENT_ID,
          httpBaseUrl: "https://studio-mac.local:7455/",
          hostKeyFingerprint: HOST_KEY,
          kind: "awdl",
          tlsTrust: "pinned-host",
          service: { serviceInterface: "awdl0", connectAddress: "fe80::1%awdl0" },
        },
      ],
    })!;
    const discovered = routes.filter(
      (route) =>
        Option.isSome(route.profile) &&
        (Option.getOrThrow(route.profile) as BearerConnectionProfile).httpBaseUrl ===
          "https://studio-mac.local:7455/",
    );
    expect(discovered).toHaveLength(3);
    const routeIds = new Set(routes.map((route) => connectionRouteId(route.target)));
    expect(routeIds.size).toBe(routes.length);
    for (const route of discovered) {
      expect(route.target.environmentId).toBe(ENVIRONMENT_ID);
      expect(credentialIdForRoute(route)).toBe(`host:${ENVIRONMENT_ID}:${HOST_KEY}`);
    }
  });

  it("drops a learned Remote Access route once the server stops reporting it", () => {
    const manualRemote = withProfile(direct("manual-remote", "https://desk.example.com/"), {
      hostKeyFingerprint: HOST_KEY,
      transport: "remote",
    });
    const usb = withProfile(direct("usb", "https://192.168.35.2:7455/"), {
      hostKeyFingerprint: HOST_KEY,
      transport: "usb",
      learned: true,
    });
    const entry = entryWithRoutes(paired, [usb, manualRemote, RELAY]);
    const withRemote = mergeLearnedRoutes({
      entry,
      activeRoute: entry,
      reported: [
        { httpBaseUrl: "https://192.168.35.2:7455/", kind: "usb", hostKeyFingerprint: HOST_KEY },
        {
          httpBaseUrl: "https://desk.example.com/",
          kind: "remote",
          hostKeyFingerprint: HOST_KEY,
        },
        {
          httpBaseUrl: "https://desk-away.example.com/",
          kind: "remote",
          hostKeyFingerprint: HOST_KEY,
        },
      ],
      allowInsecure: false,
    })!;
    expect(ids(withRemote)).toContain(
      `learned:${ENVIRONMENT_ID}:https://desk-away.example.com@host:${ENVIRONMENT_ID}:${HOST_KEY}`,
    );
    const withLearned = entryWithRoutes(entry, withRemote);
    const withoutRemote = mergeLearnedRoutes({
      entry: withLearned,
      activeRoute: withLearned,
      reported: [
        { httpBaseUrl: "https://192.168.35.2:7455/", kind: "usb", hostKeyFingerprint: HOST_KEY },
      ],
      allowInsecure: false,
    })!;
    expect(ids(withoutRemote)).not.toContain(
      `learned:${ENVIRONMENT_ID}:https://desk-away.example.com@host:${ENVIRONMENT_ID}:${HOST_KEY}`,
    );
    expect(ids(withoutRemote)).toEqual([
      `learned:${ENVIRONMENT_ID}:https://192.168.35.2:7455@host:${ENVIRONMENT_ID}:${HOST_KEY}`,
      "manual-remote",
      "relay",
    ]);
  });

  it("keeps learned Remote Access routes when native discovery reports only nearby endpoints", () => {
    const learnedRemote = withProfile(
      direct(
        `learned:${ENVIRONMENT_ID}:https://desk-away.example.com@host:${ENVIRONMENT_ID}:${HOST_KEY}`,
        "https://desk-away.example.com/",
      ),
      {
        hostKeyFingerprint: HOST_KEY,
        transport: "remote",
        learned: true,
      },
    );
    const entry = entryWithRoutes(paired, [learnedRemote, RELAY]);
    const routes = mergeVerifiedDiscoveredRoutes({
      entry,
      endpoints: [
        {
          environmentId: ENVIRONMENT_ID,
          httpBaseUrl: "https://192.168.35.2:7455/",
          hostKeyFingerprint: HOST_KEY,
          kind: "usb",
        },
      ],
    })!;
    expect(ids(routes)).toContain(
      `learned:${ENVIRONMENT_ID}:https://desk-away.example.com@host:${ENVIRONMENT_ID}:${HOST_KEY}`,
    );
  });

  it("refuses mismatched, unknown or unpinned endpoints", () => {
    expect(
      mergeVerifiedDiscoveredRoutes({
        entry: paired,
        endpoints: [
          {
            environmentId: ENVIRONMENT_ID,
            httpBaseUrl: "https://10.0.0.42:7455/",
            hostKeyFingerprint: OTHER_HOST_KEY,
            kind: "lan",
          },
        ],
      }),
    ).toBeNull();
    expect(
      mergeVerifiedDiscoveredRoutes({
        entry: paired,
        endpoints: [
          {
            environmentId: EnvironmentId.make("another-environment"),
            httpBaseUrl: "https://10.0.0.42:7455/",
            hostKeyFingerprint: HOST_KEY,
            kind: "lan",
          },
        ],
      }),
    ).toBeNull();
    const unpinned = entryWithRoutes(paired, [LAN, RELAY]);
    expect(
      mergeVerifiedDiscoveredRoutes({
        entry: unpinned,
        endpoints: [
          {
            environmentId: ENVIRONMENT_ID,
            httpBaseUrl: "https://10.0.0.42:7455/",
            hostKeyFingerprint: HOST_KEY,
            kind: "lan",
          },
        ],
      }),
    ).toBeNull();
  });
});

describe("one host key per environment", () => {
  const HOST_KEY_HEX = "95b99fb3".repeat(8);
  const OTHER_KEY_HEX = "1a".repeat(32);
  const profileOf = (route: ConnectionRoute) =>
    Option.getOrThrow(route.profile) as BearerConnectionProfile;
  const entryFor = (route: ConnectionRoute): ConnectionCatalogEntry => ({
    target: route.target,
    profile: route.profile,
    enabled: true,
  });
  const httpsLan = (id: string) => direct(id, "https://10.0.0.42:7455/");

  it("reads the key a saved connection id names", () => {
    expect(
      connectionIdHostKeyFingerprint(
        bearerConnectionId(ENVIRONMENT_ID, "https://10.0.0.42:7455/", HOST_KEY_HEX),
      ),
    ).toBe(HOST_KEY_HEX);
    expect(
      connectionIdHostKeyFingerprint(
        bearerConnectionId(ENVIRONMENT_ID, "https://10.0.0.42:7455/", HOST_KEY_HEX, {
          serviceInterface: "en0",
        }),
      ),
    ).toBe(HOST_KEY_HEX);
    expect(
      connectionIdHostKeyFingerprint(hostCredentialConnectionId(ENVIRONMENT_ID, HOST_KEY_HEX)),
    ).toBeUndefined();
    expect(connectionIdHostKeyFingerprint("lan")).toBeUndefined();
    expect(
      connectionIdHostKeyFingerprint(
        `bearer:${ENVIRONMENT_ID}:https://10.0.0.42:7455/@host:x:not-hex`,
      ),
    ).toBeUndefined();
  });

  it("gives an unpinned HTTPS route the key its sibling route proved", () => {
    const paired = withProfile(LAN, { hostKeyFingerprint: HOST_KEY_HEX });
    const discovered = httpsLan(`bearer:${ENVIRONMENT_ID}:https://10.0.0.42:7455`);
    const entry = entryWithRoutes(entryFor(paired), [paired, discovered]);
    const alternate = entry.alternateRoutes![0]!;
    expect(profileOf(alternate).hostKeyFingerprint).toBe(HOST_KEY_HEX);
    // The pin arrives without a trust decision, so platform trust is still tried first.
    expect(profileOf(alternate).tlsTrust).toBeUndefined();
    expect(resolveRouteTlsTrustCandidates(profileOf(alternate))).toEqual([
      "system-ca",
      "pinned-host",
    ]);
  });

  it("gives an attempt the key of a route it is not dialling", () => {
    const paired = withProfile(LAN, { hostKeyFingerprint: HOST_KEY_HEX });
    const discovered = httpsLan(`bearer:${ENVIRONMENT_ID}:https://10.0.0.42:7455`);
    const entry = entryWithRoutes(entryFor(paired), [paired, discovered]);
    const attempt = routeEntry(entry, discovered);
    expect(profileOf({ target: attempt.target, profile: attempt.profile }).hostKeyFingerprint).toBe(
      HOST_KEY_HEX,
    );
    expect(attempt.alternateRoutes).toBeUndefined();
  });

  it("gives a lone route the key its own connection id names", () => {
    const id = bearerConnectionId(ENVIRONMENT_ID, "https://10.0.0.42:7455/", HOST_KEY_HEX);
    const relaunched = httpsLan(id);
    const entry = entryWithRoutes(entryFor(relaunched), [relaunched]);
    expect(profileOf({ target: entry.target, profile: entry.profile }).hostKeyFingerprint).toBe(
      HOST_KEY_HEX,
    );
    expect(profileOf({ target: entry.target, profile: entry.profile }).connectionId).toBe(id);
  });

  it("leaves plain HTTP, pinned hosts and other environments alone", () => {
    const pinned = withProfile(httpsLan("pinned"), { hostKeyFingerprint: OTHER_KEY_HEX });
    const entry = entryWithRoutes(entryFor(pinned), [pinned]);
    expect(routeEntry(entry, LAN).profile).toBe(LAN.profile);
    expect(routeEntry(entry, pinned).profile).toBe(pinned.profile);
    const foreign = httpsLan("foreign");
    const foreignProfile = profileOf(foreign);
    const otherEnvironment = {
      target: foreign.target,
      profile: Option.some(
        new BearerConnectionProfile({
          ...foreignProfile,
          environmentId: EnvironmentId.make("another-environment"),
        }),
      ),
    };
    expect(routeWithInheritedHostKey(otherEnvironment, HOST_KEY_HEX)).toBe(otherEnvironment);
  });
});
