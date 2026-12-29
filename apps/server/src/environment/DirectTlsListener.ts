// oxlint-disable effecttsgo/node-builtin-import -- Direct TLS reuses the raw Node HTTP server's connection pipeline.
import type * as NodeHttp from "node:http";
import * as NodeNet from "node:net";
import * as NodeTls from "node:tls";

import type { EnvironmentTransportIdentity } from "@t3tools/contracts/environment";
import { isWildcardHost } from "@t3tools/shared/hostClassification";
import * as Cause from "effect/Cause";
import * as Context from "effect/Context";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Stream from "effect/Stream";
import * as SubscriptionRef from "effect/SubscriptionRef";

import { loopbackBindAddress, markDirectTlsSocket } from "../auth/utils.ts";
import * as ServerConfig from "../config.ts";
import * as ManagedLimits from "../policy/managedLimits.ts";
import * as ManagedPolicy from "../policy/ManagedPolicy.ts";
import * as DirectTransportIdentity from "./DirectTransportIdentity.ts";
import * as DirectTransportStatus from "./DirectTransportStatus.ts";

export interface DirectTlsListenerStatus {
  readonly listening: boolean;
  readonly host: string | undefined;
  readonly port: number;
  readonly identity: EnvironmentTransportIdentity | undefined;
}

export class DirectTlsListener extends Context.Service<
  DirectTlsListener,
  {
    readonly getStatus: Effect.Effect<DirectTlsListenerStatus>;
    readonly statusChanges: Stream.Stream<DirectTlsListenerStatus>;
    /** Settles after the one startup bind attempt, whether it succeeded or stayed off. */
    readonly ready: Effect.Effect<void>;
  }
>()("t3/environment/DirectTlsListener") {}

const statusFor = (port: number): DirectTlsListenerStatus => ({
  listening: false,
  host: undefined,
  port,
  identity: undefined,
});

function resolveDirectBindHost(config: Pick<ServerConfig.ServerConfig["Service"], "host">): string {
  const configured = config.host?.trim();
  if (
    configured !== undefined &&
    configured.length > 0 &&
    !isWildcardHost(configured) &&
    loopbackBindAddress(configured) === undefined
  ) {
    return configured;
  }
  return "::";
}

function isAddressFamilyUnavailable(cause: unknown): boolean {
  if (!(cause instanceof Error) || !("code" in cause)) return false;
  return cause.code === "EAFNOSUPPORT" || cause.code === "EADDRNOTAVAIL";
}

function bindFailureCode(cause: unknown): string | undefined {
  if (!(cause instanceof Error) || !("code" in cause) || typeof cause.code !== "string") {
    return undefined;
  }
  return cause.code;
}

interface BoundListener {
  readonly listening: true;
  readonly host: string;
  readonly port: number;
}

type BindResult =
  | BoundListener
  | {
      readonly listening: false;
      readonly cause: unknown;
    };

/** @public */
export const make = Effect.fn("DirectTlsListener.make")(function* (input: {
  readonly server: NodeHttp.Server;
  readonly host: string;
  readonly port: number;
  readonly privateKeyPem: string;
  readonly certificatePem: string;
  readonly identity: EnvironmentTransportIdentity;
}) {
  const sockets = new Set<NodeNet.Socket>();
  const tlsServer = NodeTls.createServer(
    {
      key: input.privateKeyPem,
      cert: input.certificatePem,
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
      ALPNProtocols: ["http/1.1"],
    },
    (socket) => {
      markDirectTlsSocket(socket);
      sockets.add(socket);
      socket.once("close", () => sockets.delete(socket));
      socket.on("error", () => {
        // The HTTP parser reports request failures; a peer reset must not become an uncaught error.
      });
      input.server.emit("connection", socket);
    },
  );

  const runLog = Effect.runForkWith(yield* Effect.context<never>());
  let started = false;
  tlsServer.on("error", (cause) => {
    if (!started) return;
    runLog(
      Effect.logWarning("Direct TLS listener reported an error.", {
        host: input.host,
        port: input.port,
        code: bindFailureCode(cause),
      }),
    );
  });
  tlsServer.on("tlsClientError", () => {
    // Rejected handshakes are unauthenticated probes; never reflect peer input into logs.
  });

  const bind = (host: string) =>
    Effect.callback<BindResult>((resume) => {
      let settled = false;
      const onListening = () => {
        if (settled) return;
        settled = true;
        started = true;
        const address = tlsServer.address();
        resume(
          Effect.succeed({
            listening: true,
            host,
            port: typeof address === "object" && address !== null ? address.port : input.port,
          }),
        );
      };
      const onError = (cause: unknown) => {
        if (settled) return;
        settled = true;
        resume(Effect.succeed({ listening: false, cause }));
      };
      tlsServer.once("listening", onListening);
      tlsServer.once("error", onError);
      tlsServer.listen({ port: input.port, host, ipv6Only: false });
      return Effect.sync(() => {
        if (settled) return;
        settled = true;
        tlsServer.off("listening", onListening);
        tlsServer.off("error", onError);
        if (tlsServer.listening) tlsServer.close();
      });
    });

  let bound: BoundListener | undefined;
  const primary = yield* bind(input.host);
  if (primary.listening) {
    bound = primary;
  } else {
    if (isAddressFamilyUnavailable(primary.cause)) {
      const fallback = yield* bind("0.0.0.0");
      if (fallback.listening) {
        bound = fallback;
      } else {
        yield* Effect.logWarning(
          "Direct TLS listener could not bind; direct transport stays off.",
          {
            host: "0.0.0.0",
            port: input.port,
            code: bindFailureCode(fallback.cause),
          },
        );
      }
    } else {
      yield* Effect.logWarning("Direct TLS listener could not bind; direct transport stays off.", {
        host: input.host,
        port: input.port,
        code: bindFailureCode(primary.cause),
      });
    }
  }

  yield* Effect.addFinalizer(() =>
    Effect.sync(() => {
      for (const socket of sockets) socket.destroy();
      if (tlsServer.listening) tlsServer.close();
    }),
  );

  if (bound === undefined) {
    return {
      listening: false,
      host: undefined,
      port: input.port,
      identity: undefined,
    } satisfies DirectTlsListenerStatus;
  }
  yield* Effect.logInfo("Direct TLS 1.3 listener ready.", {
    host: bound.host,
    port: bound.port,
    hostKeyFingerprint: input.identity.hostKeyFingerprint,
  });
  return { ...bound, identity: input.identity } satisfies DirectTlsListenerStatus;
});

/** @public */
export const layer = (input: {
  readonly server: () => NodeHttp.Server;
  readonly routesReady: Effect.Effect<void>;
  readonly readySignal?: Deferred.Deferred<void>;
}) =>
  Layer.effect(
    DirectTlsListener,
    Effect.gen(function* () {
      const config = yield* ServerConfig.ServerConfig;
      const policy = yield* ManagedPolicy.ManagedPolicy;
      const transportStatus = yield* Effect.serviceOption(
        DirectTransportStatus.DirectTransportStatusService,
      );
      const initial = statusFor(config.directPort);
      const publishStatus = (status: DirectTlsListenerStatus) =>
        Option.isNone(transportStatus) ? Effect.void : transportStatus.value.setStatus(status);
      const signalReady = (ready: Deferred.Deferred<void>) =>
        Deferred.succeed(ready, undefined).pipe(
          Effect.andThen(
            input.readySignal === undefined
              ? Effect.void
              : Deferred.succeed(input.readySignal, undefined),
          ),
          Effect.orDie,
        );
      if (config.directPort <= 0 || !ManagedLimits.allowsRemoteClients(policy)) {
        const ready = yield* Deferred.make<void>();
        yield* publishStatus(initial);
        yield* signalReady(ready);
        return DirectTlsListener.of({
          getStatus: Effect.succeed(initial),
          statusChanges: Stream.make(initial),
          ready: Deferred.await(ready),
        });
      }

      const transportIdentityService = yield* DirectTransportIdentity.DirectTransportIdentity;
      const material = yield* transportIdentityService.material;
      const transportIdentityOption = yield* transportIdentityService.getIdentity;
      if (Option.isNone(material) || Option.isNone(transportIdentityOption)) {
        const ready = yield* Deferred.make<void>();
        yield* publishStatus(initial);
        yield* signalReady(ready);
        return DirectTlsListener.of({
          getStatus: Effect.succeed(initial),
          statusChanges: Stream.make(initial),
          ready: Deferred.await(ready),
        });
      }
      const identity = material.value;
      const transportIdentity: EnvironmentTransportIdentity = transportIdentityOption.value;
      const statusRef = yield* SubscriptionRef.make(initial);
      const ready = yield* Deferred.make<void>();
      const host = resolveDirectBindHost(config);

      yield* input.routesReady.pipe(
        Effect.andThen(
          make({
            server: input.server(),
            host,
            port: config.directPort,
            privateKeyPem: identity.privateKeyPem,
            certificatePem: identity.certificatePem,
            identity: transportIdentity,
          }),
        ),
        Effect.tap((status) =>
          SubscriptionRef.set(statusRef, status).pipe(Effect.andThen(publishStatus(status))),
        ),
        Effect.catchCause((cause) =>
          Effect.logWarning("Direct TLS startup failed; direct transport stays off.", {
            cause: Cause.pretty(cause),
          }).pipe(Effect.asVoid),
        ),
        Effect.ensuring(signalReady(ready)),
        Effect.forkScoped,
      );

      return DirectTlsListener.of({
        getStatus: SubscriptionRef.get(statusRef),
        statusChanges: SubscriptionRef.changes(statusRef),
        ready: Deferred.await(ready),
      });
    }),
  );
