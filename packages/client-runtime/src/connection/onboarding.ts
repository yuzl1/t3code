import { msg } from "gt-i18n";
import { detailFromError, translatableDetail } from "../errors/translatable.ts";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { ExecutionEnvironmentDescriptor } from "@t3tools/contracts/environment";
import type { DesktopSshEnvironmentTarget } from "@t3tools/contracts/ipc";
import type { DirectTlsTrust } from "@t3tools/contracts/server";
import { resolveRemotePairingTarget } from "@t3tools/shared/remote";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as SubscriptionRef from "effect/SubscriptionRef";
import * as HttpClient from "effect/http/HttpClient";

import * as DirectTransport from "../platform/directTransport.ts";
import {
  bootstrapRemoteBearerSession,
  exchangeRemoteDpopAccessToken,
} from "../authorization/remote.ts";
import {
  deriveWsBaseUrl,
  environmentEndpointUrl,
  normalizeHttpBaseUrl,
} from "../environment/endpoint.ts";
import { fetchRemoteEnvironmentDescriptor } from "../environment/descriptor.ts";
import { verifyRemoteHostIdentity } from "./hostIdentity.ts";
import * as ClientCapabilities from "../platform/capabilities.ts";
import * as ManagedRelay from "../relay/managedRelay.ts";
import {
  discoveredServiceRoute,
  discoveredServiceTarget,
  discoveredVerifiedEndpoint,
  type DiscoveredEnvironmentService,
} from "./discovery.ts";
import { executeEnvironmentHttpRequest, makeEnvironmentHttpApiGroupClient } from "../rpc/http.ts";
import {
  BearerConnectionCredential,
  BearerConnectionProfile,
  BearerConnectionRegistration,
  type ConnectionCatalogEntry,
  type ConnectionCredential,
  DpopConnectionCredential,
  resolveDirectTlsTrustCandidates,
  serviceRouteForProfile,
  SshConnectionProfile,
  SshConnectionRegistration,
} from "./catalog.ts";
import * as ConnectionCredentialStore from "./credentialStore.ts";
import { mapRemoteDpopEnvironmentError, mapRemoteEnvironmentError } from "./errors.ts";
import {
  BearerConnectionTarget,
  ConnectionBlockedError,
  ConnectionTransientError,
  type DirectServiceRoute,
  SshConnectionTarget,
  type ConnectionAttemptError,
} from "./model.ts";
import * as Persistence from "../platform/persistence.ts";
import * as EnvironmentRegistry from "./registry.ts";
import * as EnvironmentSupervisor from "./supervisor.ts";
import { executeConnectedEnvironmentHttpRequest } from "../state/environmentHttpAuth.ts";
import { orchestrationProtocolCompatibilityError } from "./compatibility.ts";
import {
  bearerConnectionId,
  connectionRouteId,
  connectionRoutes,
  credentialIdForRoute,
  entryHostKeyFingerprint,
  isRelayLearnedRoute,
  routeEntry,
  signsInThroughConnect,
  sshTargetKey,
} from "./routes.ts";

export interface PairingConnectionInput {
  readonly pairingUrl?: string;
  readonly host?: string;
  readonly pairingCode?: string;
  /** A credential minted directly by the host for this device, rather than typed by the user. */
  readonly pairingCredential?: string;
  readonly expectedEnvironmentId?: EnvironmentId;
  /** Fingerprint learned over Bonjour, a QR code, or an already paired route. */
  readonly expectedHostKeyFingerprint?: string;
  readonly tlsTrust?: DirectTlsTrust;
  readonly transport?: BearerConnectionProfile["transport"];
  readonly service?: DirectServiceRoute;
}

export interface SshConnectionInput {
  readonly target: DesktopSshEnvironmentTarget;
  readonly label?: string;
  readonly expectedEnvironmentId?: EnvironmentId;
}

export interface DirectPairingInput {
  readonly environmentId: EnvironmentId;
  /** A route T3 Connect found (`isRelayLearnedRoute`). */
  readonly routeId: string;
}

export interface NearbyPairingInput {
  /** A verified `_t3code._tcp` host this device has not paired with yet. */
  readonly service: DiscoveredEnvironmentService;
  /** The name the host lists this device under; defaults to the client's device label. */
  readonly label?: string;
}

export interface BearerConnectionUpdateInput {
  readonly environmentId: EnvironmentId;
  readonly httpBaseUrl: string;
  readonly tlsTrust?: DirectTlsTrust;
  readonly transport?: BearerConnectionProfile["transport"];
  readonly service?: DirectServiceRoute;
}

export class ConnectionOnboarding extends Context.Service<
  ConnectionOnboarding,
  {
    readonly registerPairing: (
      input: PairingConnectionInput,
    ) => Effect.Effect<
      EnvironmentId,
      ConnectionAttemptError | Persistence.ConnectionPersistenceError
    >;
    readonly registerSsh: (
      input: SshConnectionInput,
    ) => Effect.Effect<
      EnvironmentId,
      ConnectionAttemptError | Persistence.ConnectionPersistenceError
    >;
    /**
     * Pairs this device with an address T3 Connect found, using a code the host mints over the
     * live Connect session and binds to this device's key. The host lists the new session like
     * any paired device; a T3 Connect sign-out removes it from this device.
     */
    readonly pairDirectly: (
      input: DirectPairingInput,
    ) => Effect.Effect<void, ConnectionAttemptError | Persistence.ConnectionPersistenceError>;
    /**
     * Pairs with a host found on the local network using a credential the host mints for this
     * device over the verified direct connection, then saves the route to the same environment.
     */
    readonly pairNearby: (
      input: NearbyPairingInput,
    ) => Effect.Effect<
      EnvironmentId,
      ConnectionAttemptError | Persistence.ConnectionPersistenceError
    >;
    readonly updateBearer: (
      input: BearerConnectionUpdateInput,
    ) => Effect.Effect<void, ConnectionAttemptError | Persistence.ConnectionPersistenceError>;
    /** Whether `host` answers this device as `environmentId`. Nothing is sent but the question. */
    readonly reaches: (input: {
      readonly host: string;
      readonly environmentId: EnvironmentId;
      readonly expectedHostKeyFingerprint?: string;
      readonly transport?: BearerConnectionProfile["transport"];
      readonly service?: DirectServiceRoute;
    }) => Effect.Effect<boolean>;
  }
>()("@t3tools/client-runtime/connection/onboarding/ConnectionOnboarding") {}

const resolvePairingTarget = Effect.fn("clientRuntime.connection.onboarding.resolvePairingTarget")(
  function* (input: PairingConnectionInput) {
    return yield* Effect.try({
      try: () => resolveRemotePairingTarget(input),
      catch: (cause) =>
        new ConnectionBlockedError({
          reason: "configuration",
          ...(cause instanceof Error
            ? detailFromError(cause)
            : translatableDetail(msg("The pairing details are invalid."))),
        }),
    });
  },
);

function differentMachineError(label: string) {
  return new ConnectionBlockedError({
    reason: "configuration",
    ...translatableDetail(
      msg`That address reaches ${{ host: label }}, a different machine. Add it as its own environment instead.`,
    ),
  });
}

function directServiceProfileFields(service: DirectServiceRoute | undefined) {
  return {
    ...(service?.serviceName === undefined ? {} : { serviceName: service.serviceName }),
    ...(service?.serviceType === undefined ? {} : { serviceType: service.serviceType }),
    ...(service?.serviceDomain === undefined ? {} : { serviceDomain: service.serviceDomain }),
    ...(service?.serviceInterface === undefined
      ? {}
      : { serviceInterface: service.serviceInterface }),
    ...(service?.connectAddress === undefined ? {} : { connectAddress: service.connectAddress }),
  };
}

function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.replace(/^\[|\]$/gu, "").toLowerCase();
  return (
    normalized === "localhost" ||
    normalized.endsWith(".localhost") ||
    normalized === "::1" ||
    /^127\./u.test(normalized)
  );
}

function tlsTrustCandidatesForUrl(
  httpBaseUrl: string,
  input: {
    readonly hostKeyFingerprint?: string;
    readonly tlsTrust?: DirectTlsTrust;
  },
): ReadonlyArray<DirectTlsTrust | undefined> {
  const url = new URL(httpBaseUrl);
  if (url.protocol !== "https:" || isLoopbackHostname(url.hostname)) return [undefined];
  return resolveDirectTlsTrustCandidates(input);
}

const selectHttpClient = Effect.fn("clientRuntime.connection.onboarding.selectHttpClient")(
  function* (target: DirectTransport.DirectTransportTarget) {
    const standard = yield* HttpClient.HttpClient;
    if (!DirectTransport.needsRouteAwareDirectTransport(target)) return standard;
    const directTransport = yield* DirectTransport.DirectTransport;
    return yield* directTransport.httpClientFor(target, standard);
  },
);

const preparePairingRegistration = Effect.fn(
  "clientRuntime.connection.onboarding.preparePairingRegistration",
)(function* (input: PairingConnectionInput) {
  const target = yield* resolvePairingTarget(input);
  const presentation = yield* ClientCapabilities.ClientPresentation;
  const tlsTrustCandidates = tlsTrustCandidatesForUrl(target.httpBaseUrl, {
    ...(input.expectedHostKeyFingerprint === undefined
      ? {}
      : { hostKeyFingerprint: input.expectedHostKeyFingerprint }),
    ...(input.tlsTrust === undefined ? {} : { tlsTrust: input.tlsTrust }),
  });
  let verificationFailure: ConnectionAttemptError | undefined;
  let verified:
    | {
        readonly descriptor: ExecutionEnvironmentDescriptor;
        readonly endpointHttpClient: HttpClient.HttpClient;
        readonly hostKeyFingerprint: string | null;
        readonly tlsTrust: DirectTlsTrust | undefined;
      }
    | undefined;
  for (const tlsTrust of tlsTrustCandidates) {
    const endpointHttpClient = yield* selectHttpClient({
      httpBaseUrl: target.httpBaseUrl,
      ...(input.expectedHostKeyFingerprint === undefined
        ? {}
        : { hostKeyFingerprint: input.expectedHostKeyFingerprint }),
      ...(tlsTrust === undefined ? {} : { tlsTrust }),
      ...(input.transport === undefined ? {} : { transport: input.transport }),
      ...(input.service === undefined ? {} : { service: input.service }),
    });
    const descriptorResult = yield* fetchRemoteEnvironmentDescriptor({
      httpBaseUrl: target.httpBaseUrl,
    }).pipe(
      Effect.mapError(mapRemoteEnvironmentError),
      Effect.provideService(HttpClient.HttpClient, endpointHttpClient),
      Effect.result,
    );
    if (Result.isFailure(descriptorResult)) {
      verificationFailure = descriptorResult.failure;
      continue;
    }
    const descriptor = descriptorResult.success;
    if (
      input.expectedEnvironmentId !== undefined &&
      descriptor.environmentId !== input.expectedEnvironmentId
    ) {
      return yield* differentMachineError(descriptor.label);
    }
    const expectedHostKeyFingerprint =
      input.expectedHostKeyFingerprint ?? descriptor.transportIdentity?.hostKeyFingerprint;
    const hostProofResult = yield* verifyRemoteHostIdentity({
      httpBaseUrl: target.httpBaseUrl,
      expectedEnvironmentId: descriptor.environmentId,
      ...(expectedHostKeyFingerprint === undefined ? {} : { expectedHostKeyFingerprint }),
    }).pipe(Effect.provideService(HttpClient.HttpClient, endpointHttpClient), Effect.result);
    if (Result.isFailure(hostProofResult)) {
      verificationFailure = hostProofResult.failure;
      continue;
    }
    verified = {
      descriptor,
      endpointHttpClient,
      hostKeyFingerprint: hostProofResult.success,
      tlsTrust,
    };
    break;
  }
  if (verified === undefined) {
    return yield* (
      verificationFailure ??
      new ConnectionBlockedError({
        reason: "configuration",
        ...translatableDetail(msg("The environment URL is invalid.")),
      })
    );
  }
  const { descriptor, endpointHttpClient, hostKeyFingerprint, tlsTrust } = verified;
  return yield* Effect.gen(function* () {
    const connectionId = bearerConnectionId(
      descriptor.environmentId,
      target.httpBaseUrl,
      hostKeyFingerprint ?? undefined,
      input.service,
    );
    const route = {
      target: new BearerConnectionTarget({
        environmentId: descriptor.environmentId,
        label: descriptor.label,
        connectionId,
      }),
      profile: new BearerConnectionProfile({
        connectionId,
        environmentId: descriptor.environmentId,
        label: descriptor.label,
        httpBaseUrl: target.httpBaseUrl,
        wsBaseUrl: target.wsBaseUrl,
        ...(hostKeyFingerprint === null ? {} : { hostKeyFingerprint }),
        ...(tlsTrust === undefined ? {} : { tlsTrust }),
        ...(input.transport === undefined ? {} : { transport: input.transport }),
        ...directServiceProfileFields(input.service),
      }),
    };
    // The registry checks again under its lease; this early check keeps a refused code unspent.
    if (input.expectedEnvironmentId === undefined) {
      const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
      yield* registry.assertKnownAddress({ ...route, profile: Option.some(route.profile) });
    }
    const compatibilityError = orchestrationProtocolCompatibilityError(descriptor);
    // An outdated server is still saved so it can be updated from this client.
    if (compatibilityError !== null && compatibilityError.serverUpdateRequired !== true) {
      return yield* compatibilityError;
    }
    // A key-bound session renews itself, but only on a host that can renew it. The proof is made
    // before the one-time code is sent, so a device that cannot sign keeps the code for bearer.
    const signer = yield* Effect.serviceOption(ManagedRelay.ManagedRelayDpopSigner);
    const dpopProof =
      descriptor.capabilities.accessTokenRenewal === true && Option.isSome(signer)
        ? yield* signer.value
            .createProof({
              method: "POST",
              url: environmentEndpointUrl(target.httpBaseUrl, "/oauth/token"),
            })
            .pipe(Effect.option)
        : Option.none<string>();
    if (Option.isSome(dpopProof)) {
      const access = yield* exchangeRemoteDpopAccessToken({
        httpBaseUrl: target.httpBaseUrl,
        credential: target.credential,
        clientMetadata: presentation.metadata,
        dpopProof: dpopProof.value,
      }).pipe(
        // A rejected pairing code carries no DPoP reason; only a reported DPoP failure gets its hint.
        Effect.mapError((error) =>
          error._tag === "EnvironmentAuthInvalidError" && error.dpopFailureReason !== undefined
            ? mapRemoteDpopEnvironmentError(error, "direct")
            : mapRemoteEnvironmentError(error),
        ),
      );
      return new BearerConnectionRegistration({
        ...route,
        credential: new DpopConnectionCredential({
          accessToken: access.access_token,
          expiresAtEpochMs: (yield* Clock.currentTimeMillis) + access.expires_in * 1_000,
        }),
      });
    }
    const access = yield* bootstrapRemoteBearerSession({
      httpBaseUrl: target.httpBaseUrl,
      credential: target.credential,
      clientMetadata: presentation.metadata,
    }).pipe(Effect.mapError(mapRemoteEnvironmentError));

    return new BearerConnectionRegistration({
      ...route,
      credential: new BearerConnectionCredential({
        token: access.access_token,
      }),
    });
  }).pipe(Effect.provideService(HttpClient.HttpClient, endpointHttpClient));
});

const registerPairingConnection = Effect.fn(
  "clientRuntime.connection.onboarding.registerPairingConnection",
)(function* (input: PairingConnectionInput) {
  const registration = yield* preparePairingRegistration(input);
  const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
  const knownAddressOnly = input.expectedEnvironmentId === undefined;
  if (!(yield* registry.register(registration, { knownAddressOnly }))) {
    return registration.target.environmentId;
  }
  yield* registry.setCompatibility(registration.target.environmentId, null);
  yield* registry
    .setEnabled(registration.target.environmentId, true)
    .pipe(Effect.catchTags({ EnvironmentNotRegisteredError: () => Effect.void }));
  return registration.target.environmentId;
});

const LOCAL_PAIRING_REQUEST_TIMEOUT_MS = 8_000;
const LOCAL_PAIRING_VERIFY_TIMEOUT_MS = 6_000;

function nearbyIdentityError() {
  return new ConnectionBlockedError({
    reason: "configuration",
    ...translatableDetail(msg("This nearby host did not prove the identity it advertised.")),
    hop: "server",
  });
}

function nearbyPairingUnsupportedError(detail: string) {
  return new ConnectionBlockedError({ reason: "unsupported", ...translatableDetail(detail) });
}

const pairNearbyConnection = Effect.fn("clientRuntime.connection.onboarding.pairNearby")(function* (
  input: NearbyPairingInput,
) {
  const service = input.service;
  const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
  const endpointHttpClient = yield* selectHttpClient(discoveredServiceTarget(service));
  // The host must prove who it is before this device asks it for a credential.
  const descriptor = yield* Effect.gen(function* () {
    const descriptor = yield* fetchRemoteEnvironmentDescriptor({
      httpBaseUrl: service.httpBaseUrl,
      timeoutMs: LOCAL_PAIRING_VERIFY_TIMEOUT_MS,
      hedge: false,
    }).pipe(Effect.mapError(mapRemoteEnvironmentError));
    if (descriptor.environmentId !== service.environmentId) {
      return yield* differentMachineError(descriptor.label);
    }
    if (
      descriptor.transportIdentity?.hostKeyFingerprint !== service.hostKeyFingerprint ||
      descriptor.transportIdentity.tlsPort !== service.port
    ) {
      return yield* nearbyIdentityError();
    }
    yield* verifyRemoteHostIdentity({
      httpBaseUrl: service.httpBaseUrl,
      expectedEnvironmentId: service.environmentId,
      expectedHostKeyFingerprint: service.hostKeyFingerprint,
      timeoutMs: LOCAL_PAIRING_VERIFY_TIMEOUT_MS,
    });
    return descriptor;
  }).pipe(Effect.provideService(HttpClient.HttpClient, endpointHttpClient));

  const saved = (yield* SubscriptionRef.get(registry.entries)).get(service.environmentId);
  const pinned = saved === undefined ? undefined : entryHostKeyFingerprint(saved);
  if (pinned !== undefined && pinned !== service.hostKeyFingerprint) {
    return yield* nearbyIdentityError();
  }
  if (saved !== undefined && pinned === service.hostKeyFingerprint) {
    // Already paired: only this address is new, so merge it and let the supervisor reconnect.
    yield* registry.applyVerifiedDiscoveredEndpoints({
      environmentId: saved.target.environmentId,
      endpoints: [discoveredVerifiedEndpoint(service)],
    });
    return saved.target.environmentId;
  }

  if (
    descriptor.capabilities.localAutoPairing !== true ||
    descriptor.capabilities.accessTokenRenewal !== true
  ) {
    return yield* nearbyPairingUnsupportedError(
      msg("Update T3 Code on this environment to pair nearby devices without a code."),
    );
  }

  const signer = yield* Effect.serviceOption(ManagedRelay.ManagedRelayDpopSigner);
  if (Option.isNone(signer)) {
    return yield* nearbyPairingUnsupportedError(
      msg("This device cannot create the key this environment requires for nearby pairing."),
    );
  }
  const presentation = yield* ClientCapabilities.ClientPresentation;
  const label = input.label?.trim() || presentation.metadata.label?.trim() || undefined;
  const pairingUrl = environmentEndpointUrl(service.httpBaseUrl, "/api/auth/local-pairing");
  const proof = yield* signer.value.createProof({ method: "POST", url: pairingUrl }).pipe(
    Effect.mapError(
      () =>
        new ConnectionBlockedError({
          reason: "configuration",
          ...translatableDetail(msg("Could not create the nearby pairing proof.")),
        }),
    ),
  );
  const issued = yield* Effect.gen(function* () {
    const client = yield* makeEnvironmentHttpApiGroupClient(service.httpBaseUrl, "auth");
    return yield* executeEnvironmentHttpRequest(
      pairingUrl,
      LOCAL_PAIRING_REQUEST_TIMEOUT_MS,
      client.localPairing({
        headers: { dpop: proof },
        payload: label === undefined ? {} : { label },
      }),
    );
  }).pipe(
    Effect.mapError((error) => mapRemoteDpopEnvironmentError(error, "direct")),
    Effect.provideService(HttpClient.HttpClient, endpointHttpClient),
  );

  const registration = yield* preparePairingRegistration({
    host: service.httpBaseUrl,
    pairingCredential: issued.credential,
    expectedEnvironmentId: service.environmentId,
    expectedHostKeyFingerprint: service.hostKeyFingerprint,
    tlsTrust: service.tlsTrust,
    transport: service.transport,
    service: discoveredServiceRoute(service),
  });
  if (!(yield* registry.register(registration))) {
    return registration.target.environmentId;
  }
  yield* registry.setCompatibility(registration.target.environmentId, null);
  yield* registry
    .setEnabled(registration.target.environmentId, true)
    .pipe(Effect.catchTags({ EnvironmentNotRegisteredError: () => Effect.void }));
  return registration.target.environmentId;
});

const DIRECT_PAIRING_REQUEST_TIMEOUT_MS = 8_000;

/** Whether a host can bind a pairing code to this device's key and renew what it redeems. */
export function supportsDirectPairing(
  descriptor: Pick<ExecutionEnvironmentDescriptor, "capabilities"> | undefined,
): boolean {
  return (
    descriptor?.capabilities.sessionKeyPairing === true &&
    descriptor.capabilities.accessTokenRenewal === true
  );
}

const directPairingError = (detail: string) =>
  new ConnectionBlockedError({ reason: "configuration", ...translatableDetail(detail) });

const pairDirectlyConnection = Effect.fn("clientRuntime.connection.onboarding.pairDirectly")(
  function* (input: DirectPairingInput) {
    const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
    const generation = yield* registry.relayGeneration;
    const saved = (yield* SubscriptionRef.get(registry.entries)).get(input.environmentId);
    const savedRoutes = saved === undefined ? [] : connectionRoutes(saved);
    const route = savedRoutes.find(
      (candidate) => connectionRouteId(candidate.target) === input.routeId,
    );
    const learned = route === undefined ? null : Option.getOrNull(route.profile);
    if (
      route === undefined ||
      !isRelayLearnedRoute(route) ||
      learned?._tag !== "BearerConnectionProfile"
    ) {
      return yield* directPairingError(
        msg("Only an address T3 Connect found can be paired directly."),
      );
    }
    const mintCode = Effect.gen(function* () {
      const supervisor = yield* EnvironmentSupervisor.EnvironmentSupervisor;
      const prepared = Option.getOrNull(yield* SubscriptionRef.get(supervisor.prepared));
      if (prepared === null) {
        return yield* new ConnectionTransientError({
          reason: "endpoint-unavailable",
          ...translatableDetail(msg("Connect to this environment before pairing directly.")),
        });
      }
      const active = savedRoutes.find(
        (candidate) => connectionRouteId(candidate.target) === connectionRouteId(prepared.target),
      );
      if (!signsInThroughConnect(active)) {
        return yield* directPairingError(
          msg("Connect to this environment through T3 Connect before pairing directly."),
        );
      }
      if (!supportsDirectPairing(prepared.descriptor)) {
        return yield* directPairingError(
          msg("Update T3 Code on this environment to pair directly."),
        );
      }
      return yield* executeConnectedEnvironmentHttpRequest({
        group: "auth",
        method: "POST",
        url: (urls) => urls.pairingCredential(),
        timeoutMs: DIRECT_PAIRING_REQUEST_TIMEOUT_MS,
        request: ({ client, headers }) =>
          client.pairingCredential({ headers, payload: { bindToSessionKey: true } }),
      }).pipe(
        Effect.mapError(
          (cause) =>
            new ConnectionTransientError({
              reason: "remote-unavailable",
              ...translatableDetail(
                msg`The environment could not issue a pairing code: ${{ cause: cause.message }}`,
              ),
            }),
        ),
      );
    });
    const issued = yield* registry.run(input.environmentId, mintCode).pipe(
      Effect.catchTags({
        EnvironmentNotRegisteredError: () =>
          Effect.fail(directPairingError(msg("This environment is no longer saved."))),
      }),
    );
    const revokeUnusedCode = registry
      .run(
        input.environmentId,
        executeConnectedEnvironmentHttpRequest({
          group: "auth",
          method: "POST",
          url: (urls) => urls.revokePairingLink(),
          timeoutMs: DIRECT_PAIRING_REQUEST_TIMEOUT_MS,
          request: ({ client, headers }) =>
            client.revokePairingLink({ headers, payload: { id: issued.id } }),
        }),
      )
      .pipe(Effect.ignore);
    // The code is redeemed only after the address answers as this environment.
    const learnedService = serviceRouteForProfile(learned);
    const paired = yield* preparePairingRegistration({
      host: learned.httpBaseUrl,
      pairingCode: issued.credential,
      expectedEnvironmentId: input.environmentId,
      ...(learned.hostKeyFingerprint === undefined
        ? {}
        : { expectedHostKeyFingerprint: learned.hostKeyFingerprint }),
      ...(learned.tlsTrust === undefined ? {} : { tlsTrust: learned.tlsTrust }),
      ...(learned.transport === undefined ? {} : { transport: learned.transport }),
      ...(learnedService === undefined ? {} : { service: learnedService }),
    }).pipe(Effect.tapError(() => revokeUnusedCode));
    if (paired.credential._tag !== "DpopConnectionCredential") {
      return yield* directPairingError(msg("This device could not sign the pairing request."));
    }
    const registration = new BearerConnectionRegistration({
      target: paired.target,
      credential: paired.credential,
      profile: new BearerConnectionProfile({
        ...paired.profile,
        ...(learned.network === undefined ? {} : { network: learned.network }),
        ...(learned.transport === undefined ? {} : { transport: learned.transport }),
        pairedOver: "t3-connect",
      }),
    });
    const directPairing = { generation, routeId: input.routeId };
    if (!(yield* registry.register(registration, { directPairing }))) {
      return yield* directPairingError(msg("You signed out of T3 Connect while pairing."));
    }
  },
);

const REACHABILITY_TIMEOUT_MS = 6_000;

const isBearerProfile = Schema.is(BearerConnectionProfile);

function profileHostKeyFingerprint(entry: ConnectionCatalogEntry): string | undefined {
  const profile = Option.getOrNull(entry.profile);
  return profile?._tag === "BearerConnectionProfile" ? profile.hostKeyFingerprint : undefined;
}

function profileTransport(entry: ConnectionCatalogEntry): BearerConnectionProfile["transport"] {
  const profile = Option.getOrNull(entry.profile);
  return profile?._tag === "BearerConnectionProfile" ? profile.transport : undefined;
}

function profileService(entry: ConnectionCatalogEntry): DirectServiceRoute | undefined {
  const profile = Option.getOrNull(entry.profile);
  return profile?._tag === "BearerConnectionProfile" ? serviceRouteForProfile(profile) : undefined;
}

const reachesEnvironment = Effect.fn("clientRuntime.connection.onboarding.reachesEnvironment")(
  function* (input: {
    readonly host: string;
    readonly environmentId: EnvironmentId;
    readonly expectedHostKeyFingerprint?: string;
    readonly transport?: BearerConnectionProfile["transport"];
    readonly service?: DirectServiceRoute;
  }) {
    const httpBaseUrl = yield* Effect.try({
      try: () => normalizeHttpBaseUrl(input.host),
      catch: () =>
        new ConnectionBlockedError({
          reason: "configuration",
          ...translatableDetail(msg("The environment URL is invalid.")),
        }),
    });
    const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
    const saved = (yield* SubscriptionRef.get(registry.entries)).get(input.environmentId);
    const expectedHostKeyFingerprint =
      input.expectedHostKeyFingerprint ??
      (saved === undefined ? undefined : profileHostKeyFingerprint(saved));
    const transport =
      input.transport ?? (saved === undefined ? undefined : profileTransport(saved));
    const savedProfile = saved === undefined ? null : Option.getOrNull(saved.profile);
    const savedTlsTrust =
      savedProfile?._tag === "BearerConnectionProfile" ? savedProfile.tlsTrust : undefined;
    const service = input.service ?? (saved === undefined ? undefined : profileService(saved));
    const candidates = tlsTrustCandidatesForUrl(httpBaseUrl, {
      ...(expectedHostKeyFingerprint === undefined
        ? {}
        : { hostKeyFingerprint: expectedHostKeyFingerprint }),
      ...(savedTlsTrust === undefined ? {} : { tlsTrust: savedTlsTrust }),
    });
    for (const tlsTrust of candidates) {
      const endpointHttpClient = yield* selectHttpClient({
        httpBaseUrl,
        ...(expectedHostKeyFingerprint === undefined
          ? {}
          : { hostKeyFingerprint: expectedHostKeyFingerprint }),
        ...(tlsTrust === undefined ? {} : { tlsTrust }),
        ...(transport === undefined ? {} : { transport }),
        ...(service === undefined ? {} : { service }),
      }).pipe(Effect.option);
      if (Option.isNone(endpointHttpClient)) continue;
      const verified = yield* Effect.gen(function* () {
        const descriptor = yield* fetchRemoteEnvironmentDescriptor({
          httpBaseUrl,
          timeoutMs: REACHABILITY_TIMEOUT_MS,
        });
        if (descriptor.environmentId !== input.environmentId) return false;
        yield* verifyRemoteHostIdentity({
          httpBaseUrl,
          expectedEnvironmentId: input.environmentId,
          timeoutMs: REACHABILITY_TIMEOUT_MS,
          ...(expectedHostKeyFingerprint === undefined ? {} : { expectedHostKeyFingerprint }),
        });
        return true;
      }).pipe(
        Effect.provideService(HttpClient.HttpClient, endpointHttpClient.value),
        Effect.orElseSucceed(() => false),
      );
      if (verified) return true;
    }
    return false;
  },
  Effect.orElseSucceed(() => false),
);

const updateBearerConnection = Effect.fn(
  "clientRuntime.connection.onboarding.updateBearerConnection",
)(function* (input: BearerConnectionUpdateInput) {
  const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
  const credentials = yield* ConnectionCredentialStore.ConnectionCredentialStore;
  const saved = (yield* SubscriptionRef.get(registry.entries)).get(input.environmentId);
  const route =
    saved === undefined
      ? undefined
      : connectionRoutes(saved).find(
          (candidate) => candidate.target._tag === "BearerConnectionTarget",
        );
  const entry = saved === undefined || route === undefined ? saved : routeEntry(saved, route);
  const credential =
    entry?.target._tag === "BearerConnectionTarget"
      ? yield* credentials.get(
          credentialIdForRoute({ target: entry.target, profile: entry.profile }),
        )
      : Option.none();
  const savedFingerprint = entry === undefined ? undefined : profileHostKeyFingerprint(entry);
  const transport = input.transport ?? (entry === undefined ? undefined : profileTransport(entry));
  const savedProfile = entry === undefined ? null : Option.getOrNull(entry.profile);
  const savedTlsTrust =
    savedProfile?._tag === "BearerConnectionProfile" ? savedProfile.tlsTrust : undefined;
  const normalizedUrl = yield* Effect.try({
    try: () => normalizeHttpBaseUrl(input.httpBaseUrl),
    catch: (cause) =>
      new ConnectionBlockedError({
        reason: "configuration",
        ...(cause instanceof Error
          ? detailFromError(cause)
          : translatableDetail(msg("The environment URL is invalid."))),
      }),
  });
  const savedService =
    savedProfile?._tag === "BearerConnectionProfile"
      ? serviceRouteForProfile(savedProfile)
      : undefined;
  const sameOrigin =
    savedProfile?._tag === "BearerConnectionProfile"
      ? new URL(savedProfile.httpBaseUrl).origin === new URL(normalizedUrl).origin
      : false;
  const service = input.service ?? (sameOrigin ? savedService : undefined);
  const explicitTlsTrust = input.tlsTrust ?? savedTlsTrust;
  const trustCandidates = tlsTrustCandidatesForUrl(normalizedUrl, {
    ...(savedFingerprint === undefined ? {} : { hostKeyFingerprint: savedFingerprint }),
    ...(explicitTlsTrust === undefined ? {} : { tlsTrust: explicitTlsTrust }),
  });
  let selectedTlsTrust: DirectTlsTrust | undefined;
  let verifiedHostKeyFingerprint: string | null = null;
  let verificationFailure: ConnectionAttemptError | undefined;
  let verified = false;
  for (const tlsTrust of trustCandidates) {
    const endpointHttpClient = yield* selectHttpClient({
      httpBaseUrl: normalizedUrl,
      ...(savedFingerprint === undefined ? {} : { hostKeyFingerprint: savedFingerprint }),
      ...(tlsTrust === undefined ? {} : { tlsTrust }),
      ...(transport === undefined ? {} : { transport }),
      ...(service === undefined ? {} : { service }),
    });
    const descriptorResult = yield* fetchRemoteEnvironmentDescriptor({
      httpBaseUrl: normalizedUrl,
    }).pipe(
      Effect.mapError(mapRemoteEnvironmentError),
      Effect.provideService(HttpClient.HttpClient, endpointHttpClient),
      Effect.result,
    );
    if (Result.isFailure(descriptorResult)) {
      verificationFailure = descriptorResult.failure;
      continue;
    }
    if (descriptorResult.success.environmentId !== input.environmentId) {
      verificationFailure = differentMachineError(descriptorResult.success.label);
      continue;
    }
    const verification = yield* verifyRemoteHostIdentity({
      httpBaseUrl: normalizedUrl,
      expectedEnvironmentId: input.environmentId,
      ...(savedFingerprint === undefined ? {} : { expectedHostKeyFingerprint: savedFingerprint }),
    }).pipe(Effect.provideService(HttpClient.HttpClient, endpointHttpClient), Effect.result);
    if (Result.isSuccess(verification)) {
      verified = true;
      verifiedHostKeyFingerprint = verification.success;
      selectedTlsTrust = tlsTrust;
      break;
    }
    verificationFailure = verification.failure;
  }
  if (!verified) {
    return yield* (
      verificationFailure ??
      new ConnectionBlockedError({
        reason: "configuration",
        ...translatableDetail(msg("The environment URL is invalid.")),
      })
    );
  }
  const registration = yield* prepareBearerConnectionUpdate({
    input,
    entry: Option.fromUndefinedOr(entry),
    credential,
    ...(verifiedHostKeyFingerprint === null
      ? {}
      : { hostKeyFingerprint: verifiedHostKeyFingerprint }),
    ...(selectedTlsTrust === undefined ? {} : { tlsTrust: selectedTlsTrust }),
    ...(service === undefined ? {} : { service }),
  });
  yield* registry.register(registration);
});

export const prepareBearerConnectionUpdate = Effect.fn(
  "clientRuntime.connection.onboarding.prepareBearerConnectionUpdate",
)(function* (options: {
  readonly input: BearerConnectionUpdateInput;
  readonly entry: Option.Option<ConnectionCatalogEntry>;
  readonly credential: Option.Option<ConnectionCredential>;
  readonly hostKeyFingerprint?: string;
  readonly tlsTrust?: DirectTlsTrust;
}) {
  const entry = Option.getOrNull(options.entry);
  if (
    entry === undefined ||
    entry === null ||
    entry.target._tag !== "BearerConnectionTarget" ||
    Option.isNone(entry.profile) ||
    !isBearerProfile(entry.profile.value)
  ) {
    return yield* new ConnectionBlockedError({
      reason: "configuration",
      ...translatableDetail(msg("Only saved bearer environments can be edited.")),
    });
  }

  const credential = options.credential;
  if (Option.isNone(credential)) {
    return yield* new ConnectionBlockedError({
      reason: "authentication",
      ...translatableDetail(msg("The saved bearer credential is unavailable.")),
    });
  }

  // The server names itself, so a new address keeps the saved name.
  const label = entry.target.label;
  const httpBaseUrl = yield* Effect.try({
    try: () => normalizeHttpBaseUrl(options.input.httpBaseUrl),
    catch: (cause) =>
      new ConnectionBlockedError({
        reason: "configuration",
        ...(cause instanceof Error
          ? detailFromError(cause)
          : translatableDetail(msg("The environment URL is invalid."))),
      }),
  });
  const hostKeyFingerprint = options.hostKeyFingerprint ?? entry.profile.value.hostKeyFingerprint;
  const tlsTrust = options.tlsTrust ?? entry.profile.value.tlsTrust;
  const savedService = serviceRouteForProfile(entry.profile.value);
  const sameOrigin =
    new URL(entry.profile.value.httpBaseUrl).origin === new URL(httpBaseUrl).origin;
  const service = options.input.service ?? (sameOrigin ? savedService : undefined);
  const connectionId =
    hostKeyFingerprint === undefined
      ? entry.target.connectionId
      : bearerConnectionId(options.input.environmentId, httpBaseUrl, hostKeyFingerprint, service);
  return new BearerConnectionRegistration({
    target: new BearerConnectionTarget({
      environmentId: options.input.environmentId,
      label,
      connectionId,
    }),
    profile: new BearerConnectionProfile({
      connectionId,
      environmentId: options.input.environmentId,
      label,
      httpBaseUrl,
      wsBaseUrl: deriveWsBaseUrl(httpBaseUrl),
      ...(hostKeyFingerprint === undefined ? {} : { hostKeyFingerprint }),
      ...(tlsTrust === undefined ? {} : { tlsTrust }),
      ...(options.input.transport === undefined && entry.profile.value.transport === undefined
        ? {}
        : { transport: options.input.transport ?? entry.profile.value.transport }),
      ...directServiceProfileFields(service),
      ...(entry.profile.value.pairedOver === undefined
        ? {}
        : { pairedOver: entry.profile.value.pairedOver }),
    }),
    credential: credential.value,
  });
});

const provisionSshRegistration = Effect.fn(
  "clientRuntime.connection.onboarding.prepareSshRegistration",
)(function* (input: SshConnectionInput) {
  const gateway = yield* ClientCapabilities.SshEnvironmentGateway;
  const provisioned = yield* gateway.provision(input.target, input.expectedEnvironmentId);
  const connectionId = `ssh:${provisioned.environmentId}:${sshTargetKey(provisioned.bootstrap.target)}`;
  const label = input.label?.trim() || provisioned.label || provisioned.bootstrap.target.alias;

  const registration = new SshConnectionRegistration({
    target: new SshConnectionTarget({
      environmentId: provisioned.environmentId,
      label,
      connectionId,
    }),
    profile: new SshConnectionProfile({
      connectionId,
      environmentId: provisioned.environmentId,
      label,
      target: provisioned.bootstrap.target,
    }),
    credential: new BearerConnectionCredential({ token: provisioned.bearerToken }),
  });
  return {
    registration,
    finishTunnelClaim: provisioned.finishTunnelClaim,
    sshTunnelClaim: provisioned.bootstrap.tunnelClaim,
  };
});

const registerSshConnection = Effect.fn(
  "clientRuntime.connection.onboarding.registerSshConnection",
)(function* (input: SshConnectionInput) {
  const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
  return yield* Effect.uninterruptibleMask((restore) =>
    Effect.gen(function* () {
      const { registration, finishTunnelClaim, sshTunnelClaim } = yield* restore(
        provisionSshRegistration(input),
      );
      const { environmentId, label } = registration.target;
      // Once the write starts, its outcome must decide whether the tunnel is retained.
      const registered = yield* Effect.gen(function* () {
        if (
          input.expectedEnvironmentId !== undefined &&
          environmentId !== input.expectedEnvironmentId
        ) {
          return yield* differentMachineError(label);
        }
        return yield* registry.register(registration, {
          knownAddressOnly: input.expectedEnvironmentId === undefined,
          ...(sshTunnelClaim === undefined ? {} : { sshTunnelClaim }),
        });
      }).pipe(
        Effect.onExit(
          (exit) => finishTunnelClaim?.(Exit.isSuccess(exit) && exit.value) ?? Effect.void,
        ),
      );
      if (registered) {
        yield* registry.setCompatibility(environmentId, null);
        yield* registry
          .setEnabled(environmentId, true)
          .pipe(Effect.catchTags({ EnvironmentNotRegisteredError: () => Effect.void }));
      }
      return environmentId;
    }),
  );
});

/** @public */
export const make = Effect.gen(function* () {
  const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
  const presentation = yield* ClientCapabilities.ClientPresentation;
  const httpClient = yield* HttpClient.HttpClient;
  const ssh = yield* ClientCapabilities.SshEnvironmentGateway;
  const credentials = yield* ConnectionCredentialStore.ConnectionCredentialStore;

  // Provisioning retains the delegated onboarding operation spans.
  return ConnectionOnboarding.of({
    registerPairing: Effect.fnUntraced(
      function* (input) {
        return yield* registerPairingConnection(input);
      },
      Effect.provideService(EnvironmentRegistry.EnvironmentRegistry, registry),
      Effect.provideService(ClientCapabilities.ClientPresentation, presentation),
      Effect.provideService(HttpClient.HttpClient, httpClient),
    ),
    pairDirectly: Effect.fnUntraced(
      function* (input) {
        return yield* pairDirectlyConnection(input);
      },
      Effect.provideService(EnvironmentRegistry.EnvironmentRegistry, registry),
      Effect.provideService(ClientCapabilities.ClientPresentation, presentation),
      Effect.provideService(HttpClient.HttpClient, httpClient),
    ),
    pairNearby: Effect.fnUntraced(
      function* (input) {
        return yield* pairNearbyConnection(input);
      },
      Effect.provideService(EnvironmentRegistry.EnvironmentRegistry, registry),
      Effect.provideService(ClientCapabilities.ClientPresentation, presentation),
      Effect.provideService(HttpClient.HttpClient, httpClient),
    ),
    registerSsh: Effect.fnUntraced(
      function* (input) {
        return yield* registerSshConnection(input);
      },
      Effect.provideService(EnvironmentRegistry.EnvironmentRegistry, registry),
      Effect.provideService(ClientCapabilities.SshEnvironmentGateway, ssh),
    ),
    updateBearer: Effect.fnUntraced(
      function* (input) {
        return yield* updateBearerConnection(input);
      },
      Effect.provideService(EnvironmentRegistry.EnvironmentRegistry, registry),
      Effect.provideService(ConnectionCredentialStore.ConnectionCredentialStore, credentials),
      Effect.provideService(HttpClient.HttpClient, httpClient),
    ),
    reaches: Effect.fnUntraced(
      function* (input) {
        return yield* reachesEnvironment(input);
      },
      Effect.provideService(EnvironmentRegistry.EnvironmentRegistry, registry),
      Effect.provideService(HttpClient.HttpClient, httpClient),
    ),
  });
});

export const layer = Layer.effect(ConnectionOnboarding, make);
