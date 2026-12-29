import {
  ConnectionBlockedError,
  ConnectionTransientError,
  Connectivity,
  DirectDiscoverySource,
  Wakeups,
} from "@t3tools/client-runtime/connection";
import {
  ClientCapabilities,
  DirectTransport,
  PlatformConnectionSource,
} from "@t3tools/client-runtime/platform";
import { managedRelayAccountChanges, managedRelaySessionAtom } from "@t3tools/client-runtime/relay";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Queue from "effect/Queue";
import * as Stream from "effect/Stream";
import { msg } from "gt-i18n";
import { Platform } from "nitro-ui-core";

import {
  T3WebSocket,
  type DirectHttpRequest,
  type DirectHttpResponse,
  type NetworkPath,
  type ScannedDirectEnvironment,
} from "app-t3platform";

import { m as mNow } from "../i18n/messages.ts";
import {
  currentAppState,
  currentNetworkPath,
  lastBackgroundDurationMs,
  onAppStateChange,
  onNetworkPathChange,
} from "../platform/deviceSignals.ts";
import { t3Platform } from "../platform/native.ts";
import { appAtomRegistry } from "../state/registry.ts";
import { resolveNitroApplicationActiveWakeup } from "./appStateWakeups.ts";
import * as EnvironmentCache from "./cache.ts";
import * as EnvironmentOwnedData from "./environmentOwnedData.ts";

const unsupported = (feature: string) =>
  new ConnectionBlockedError({
    reason: "unsupported",
    detail: `${feature} environments are only available in the desktop app.`,
  });

const CLERK_TOKEN_TIMEOUT = "15 seconds";

const networkStatus = (path: NetworkPath) =>
  path.status === "online" || path.status === "offline" ? path.status : "unknown";

const layerConnectivity = Connectivity.layer({
  status: Effect.sync(() => networkStatus(currentNetworkPath())),
  changes: Stream.callback((queue) =>
    Effect.acquireRelease(
      Effect.sync(() => {
        const offer = () => Queue.offerUnsafe(queue, networkStatus(currentNetworkPath()));
        const stopNetwork = onNetworkPathChange(offer);
        const stopAppState = onAppStateChange((state) => {
          if (state === "active") offer();
        });
        return () => {
          stopNetwork();
          stopAppState();
        };
      }),
      (stop) => Effect.sync(stop),
    ).pipe(Effect.asVoid),
  ),
});

/** Wake on interface moves too; online/offline alone misses Wi-Fi to cellular. */
const networkPathChanges = Stream.callback<"network-changed">((queue) =>
  Effect.acquireRelease(
    Effect.sync(() => {
      let previous = currentNetworkPath();
      return onNetworkPathChange((path) => {
        if (
          path.status === "online" &&
          previous.status === "online" &&
          path.kind !== previous.kind
        ) {
          Queue.offerUnsafe(queue, "network-changed");
        }
        previous = path;
      });
    }),
    (stop) => Effect.sync(stop),
  ).pipe(Effect.asVoid),
);

// This module loads with the app, so it stands for when the process started.
const processStartedAtMs = Date.now();

const applicationActiveChanges = Stream.callback<
  "application-active-probe" | "application-active-long"
>((queue) =>
  Effect.acquireRelease(
    Effect.gen(function* () {
      const nowMs = yield* Clock.currentTimeMillis;
      let backgroundedAtMs = currentAppState() === "background" ? nowMs : null;
      // Only while the launch's own activation is still to come.
      let launchedAtMs: number | null = currentAppState() === "active" ? null : processStartedAtMs;
      return onAppStateChange((state) => {
        if (state === "background") {
          backgroundedAtMs = Date.now();
          return;
        }
        if (state !== "active") return;
        const wakeup = resolveNitroApplicationActiveWakeup({
          nativeBackgroundDurationMs: lastBackgroundDurationMs(),
          fallbackBackgroundedAtMs: backgroundedAtMs,
          nowMs: Date.now(),
          launchedAtMs,
        });
        backgroundedAtMs = null;
        launchedAtMs = null;
        if (wakeup !== null) Queue.offerUnsafe(queue, wakeup);
      });
    }),
    (stop) => Effect.sync(stop),
  ).pipe(Effect.asVoid),
);

const layerWakeups = Wakeups.layer({
  appState: { current: currentAppState, onChange: onAppStateChange },
  changes: Stream.mergeAll(
    [
      applicationActiveChanges,
      networkPathChanges,
      managedRelayAccountChanges(appAtomRegistry).pipe(
        Stream.map(() => "credentials-changed" as const),
      ),
    ],
    { concurrency: "unbounded" },
  ),
});

const layerCapabilities = Layer.succeedContext(
  Context.make(
    ClientCapabilities.CloudSession,
    ClientCapabilities.CloudSession.of({
      // Authorization compares sessions by reference, so this must return the atom's own object.
      identity: Effect.sync(() =>
        Option.fromNullishOr(appAtomRegistry.get(managedRelaySessionAtom)),
      ),
      clerkToken: Effect.gen(function* () {
        const session = appAtomRegistry.get(managedRelaySessionAtom);
        if (session === null) {
          return yield* new ConnectionBlockedError({
            reason: "authentication",
            detail: mNow(msg`Sign in to ${{ product: "T3 Connect" }} to connect this environment.`),
          });
        }
        const token = yield* session.readClerkToken().pipe(
          Effect.mapError(
            (error) => new ConnectionTransientError({ reason: "network", detail: error.message }),
          ),
          Effect.timeoutOrElse({
            duration: CLERK_TOKEN_TIMEOUT,
            orElse: () =>
              Effect.fail(
                new ConnectionTransientError({
                  reason: "timeout",
                  detail: mNow(msg`The ${{ product: "T3 Connect" }} session is unavailable.`),
                }),
              ),
          }),
        );
        if (token === null) {
          return yield* new ConnectionBlockedError({
            reason: "authentication",
            detail: mNow(msg`The ${{ product: "T3 Connect" }} session is unavailable.`),
          });
        }
        return token;
      }),
    }),
  ).pipe(
    Context.add(
      ClientCapabilities.PrimaryEnvironmentAuth,
      ClientCapabilities.PrimaryEnvironmentAuth.of({ bearerToken: Effect.succeedNone }),
    ),
    Context.add(ClientCapabilities.AnalyticsDevice, { id: Effect.succeedNone }),
    Context.add(
      ClientCapabilities.RelayDeviceIdentity,
      ClientCapabilities.RelayDeviceIdentity.of({ deviceId: Effect.succeedNone }),
    ),
    Context.add(
      ClientCapabilities.ClientPresentation,
      ClientCapabilities.ClientPresentation.of({
        metadata: {
          // oxlint-disable-next-line t3code/no-untranslated-copy -- product name, stored by the server
          label: "T3 Code Nitro",
          deviceType: "mobile",
          os: Platform.OS === "android" ? "Android" : "iOS",
          surface: "mobile",
        },
      }),
    ),
    Context.add(
      ClientCapabilities.SshEnvironmentGateway,
      ClientCapabilities.SshEnvironmentGateway.of({
        provision: Effect.fn("ClientCapabilities.SshEnvironmentGateway.provision")(() =>
          Effect.fail(unsupported("SSH")),
        ),
        prepare: Effect.fn("ClientCapabilities.SshEnvironmentGateway.prepare")(() =>
          Effect.fail(unsupported("SSH")),
        ),
        disconnect: Effect.fn("ClientCapabilities.SshEnvironmentGateway.disconnect")(
          () => Effect.void,
        ),
      }),
    ),
  ),
);

const layerPlatformConnectionSource = Layer.succeed(
  PlatformConnectionSource.PlatformConnectionSource,
  PlatformConnectionSource.PlatformConnectionSource.of({ registrations: Stream.empty }),
);

const parseTxtJson = (raw: string): Readonly<Record<string, string>> => {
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
};

const scannedService = (service: ScannedDirectEnvironment) => ({
  name: service.name,
  serviceType: service.serviceType,
  ...(service.serviceDomain.length > 0 ? { serviceDomain: service.serviceDomain } : {}),
  ...(service.serviceInterface.length > 0 ? { serviceInterface: service.serviceInterface } : {}),
  ...(service.connectAddress.length > 0 ? { connectAddress: service.connectAddress } : {}),
  host: service.host,
  port: service.port,
  txt: parseTxtJson(service.txtJson),
  transport: service.transport,
});

const layerDirectDiscoverySource = Layer.succeed(
  DirectDiscoverySource.DirectDiscoverySource,
  DirectDiscoverySource.DirectDiscoverySource.of({
    scan: Effect.promise(() => t3Platform().scanDirectEnvironments()).pipe(
      Effect.map((services) => services.map(scannedService)),
      Effect.catchCause((cause) =>
        Effect.logWarning("Native direct environment discovery failed.", { cause }).pipe(
          Effect.as([]),
        ),
      ),
    ),
    changes: Stream.callback<void>((queue) =>
      Effect.acquireRelease(
        Effect.sync(() => {
          const stopNetwork = onNetworkPathChange(() => Queue.offerUnsafe(queue, undefined));
          const stopAppState = onAppStateChange((state) => {
            if (state === "active") Queue.offerUnsafe(queue, undefined);
          });
          return () => {
            stopNetwork();
            stopAppState();
          };
        }),
        (stop) => Effect.sync(stop),
      ).pipe(Effect.asVoid),
    ),
  }),
);

const directRequest = (request: DirectTransport.NativeDirectHttpRequest) => {
  const target = request.target;
  const service = target.service;
  const value: DirectHttpRequest = {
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
  };
  return { value, body: request.body };
};

const nativeDirectResponse = (response: DirectHttpResponse) => ({
  status: response.status,
  statusText: response.statusText,
  headers: parseTxtJson(response.headersJson),
  body: response.body,
  url: response.url,
});

const sendDirectHttp = async (request: DirectTransport.NativeDirectHttpRequest) => {
  const { value, body } = directRequest(request);
  return nativeDirectResponse(await t3Platform().sendDirectHttp(value, body));
};

const directTransportHttpClientFor = Effect.fn("DirectTransport.DirectTransport.httpClientFor")(
  function* (
    target: DirectTransport.DirectTransportTarget,
    standard: DirectTransport.StandardHttpClient,
  ) {
    return DirectTransport.needsRouteAwareDirectTransport(target)
      ? yield* DirectTransport.makeNativeDirectHttpClient(sendDirectHttp, target)
      : standard;
  },
);

const directTransportWebSocketConstructorFor = Effect.fn(
  "DirectTransport.DirectTransport.webSocketConstructorFor",
)(
  (
    target: DirectTransport.DirectTransportTarget,
    standard: DirectTransport.StandardWebSocketConstructor,
  ) =>
    Effect.succeed(
      DirectTransport.needsRouteAwareDirectTransport(target)
        ? DirectTransport.makeNativeDirectWebSocketConstructor((url, headers, routeTarget) => {
            const socket = new T3WebSocket(
              url,
              { ...headers },
              DirectTransport.directTransportTargetJson(routeTarget),
            );
            return {
              send: (data) => socket.send(data),
              close: () => socket.close(),
              setOnOpened: (listener) => socket.setOnOpened(listener),
              setOnMessage: (listener) => socket.setOnMessage(listener),
              setOnError: (listener) => socket.setOnError(listener),
              setOnClosed: (listener) => socket.setOnClosed(listener),
            };
          }, target)
        : standard,
    ),
);

const layerDirectTransport = Layer.succeed(
  DirectTransport.DirectTransport,
  DirectTransport.DirectTransport.of({
    httpClientFor: directTransportHttpClientFor,
    webSocketConstructorFor: directTransportWebSocketConstructorFor,
  }),
);

export const layer = Layer.mergeAll(
  layerConnectivity,
  layerWakeups,
  layerCapabilities,
  layerPlatformConnectionSource,
  layerDirectDiscoverySource,
  layerDirectTransport,
  EnvironmentCache.layer,
  EnvironmentCache.queryStoreLayer,
  EnvironmentOwnedData.layer,
);
