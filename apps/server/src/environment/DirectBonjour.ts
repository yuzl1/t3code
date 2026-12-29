// oxlint-disable effecttsgo/node-builtin-import, effecttsgo/global-timers -- macOS Bonjour advertisement keeps a bounded dns-sd child with its own kill grace timer.
import * as NodeChildProcess from "node:child_process";
import * as NodeOS from "node:os";
import { advertise } from "dnssd-advertise";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Cause from "effect/Cause";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";
import * as Stream from "effect/Stream";

import * as ServerConfig from "../config.ts";
import * as ServerSettings from "../serverSettings.ts";
import * as DirectTransportStatus from "./DirectTransportStatus.ts";
import * as ServerEnvironment from "./ServerEnvironment.ts";

const DIRECT_BONJOUR_SERVICE_TYPE = "t3code";
const DIRECT_BONJOUR_PROTOCOL_VERSION = "1";

export interface BonjourAdvertisement {
  readonly name: string;
  readonly environmentId: EnvironmentId;
  readonly hostKeyFingerprint: string;
  readonly port: number;
  readonly hostname?: string;
}

export interface BonjourAdvertiseOptions {
  readonly name: string;
  readonly type: string;
  readonly protocol: string;
  readonly port: number;
  readonly txt?: Readonly<Record<string, string>>;
  readonly onError?: (error: unknown) => void;
}

export type BonjourAdvertise = (options: BonjourAdvertiseOptions) => () => Promise<void>;

export class BonjourAdvertiseError extends Schema.TaggedError<BonjourAdvertiseError>()(
  "BonjourAdvertiseError",
  { cause: Schema.Defect() },
) {
  override get message(): string {
    return "Bonjour advertisement failed.";
  }
}

export function bonjourServiceName(environmentLabel: string): string {
  const label = environmentLabel.trim();
  return label.length === 0 ? "T3 Code" : `T3 Code (${label})`;
}

export function bonjourAdvertisementOptions(
  advertisement: BonjourAdvertisement,
): BonjourAdvertiseOptions {
  return {
    name: advertisement.name,
    type: DIRECT_BONJOUR_SERVICE_TYPE,
    protocol: "tcp",
    port: advertisement.port,
    txt: {
      v: DIRECT_BONJOUR_PROTOCOL_VERSION,
      env: advertisement.environmentId,
      hk: advertisement.hostKeyFingerprint,
      tls: "1",
      ...(advertisement.hostname === undefined ? {} : { host: advertisement.hostname }),
    },
  };
}

function normalizeBonjourHostname(raw: string): string | undefined {
  const trimmed = raw.trim().replace(/\.$/u, "");
  if (trimmed.length === 0 || trimmed.length > 253 || /[\s/?#@]/u.test(trimmed)) return undefined;
  const firstLabel = trimmed.split(".", 1)[0];
  if (firstLabel === undefined || firstLabel.length === 0) return undefined;
  return `${firstLabel}.local`;
}

function localBonjourHostname(): Effect.Effect<string | undefined> {
  const fallback = () => normalizeBonjourHostname(NodeOS.hostname());
  // Bonjour advertises the macOS Local Host Name, which can differ from the
  // kernel hostname after the user renames the Mac in System Settings.
  // oxlint-disable-next-line t3code/no-global-process-runtime -- Hostname lookup runs once while the advertiser starts.
  if (process.platform !== "darwin") return Effect.succeed(fallback());
  return Effect.callback<string | undefined>((resume) => {
    NodeChildProcess.execFile(
      "/usr/sbin/scutil",
      ["--get", "LocalHostName"],
      { timeout: 1_000, encoding: "utf8" },
      (error, stdout) => {
        resume(
          Effect.succeed(
            error === null ? (normalizeBonjourHostname(stdout) ?? fallback()) : fallback(),
          ),
        );
      },
    );
  });
}

export function macBonjourAdvertisementArguments(options: BonjourAdvertiseOptions): string[] {
  const txt = Object.entries(options.txt ?? {}).map(([key, value]) => `${key}=${value}`);
  return [
    "-includep2p",
    "-includeAWDL",
    "-R",
    options.name,
    `_${options.type}._${options.protocol}`,
    "local.",
    String(options.port),
    ...txt,
  ];
}

export const makeMacBonjourAdvertise = (
  spawnProcess: typeof NodeChildProcess.spawn = NodeChildProcess.spawn,
  killGraceMs = 2_000,
): BonjourAdvertise => {
  return (options) => {
    const child = spawnProcess("/usr/bin/dns-sd", macBonjourAdvertisementArguments(options), {
      stdio: ["ignore", "ignore", "pipe"],
    });
    let stopping = false;
    let reportedError = false;
    let resolveExited!: () => void;
    const exited = new Promise<void>((resolve) => {
      resolveExited = resolve;
    });
    const reportError = (error: unknown) => {
      if (stopping || reportedError) return;
      reportedError = true;
      options.onError?.(error);
    };
    child.once("error", (error) => {
      reportError(error);
      resolveExited();
    });
    child.once("exit", (code, signal) => {
      if (!stopping) {
        const detail = stderr.trim();
        reportError(
          new Error(
            detail.length > 0
              ? detail
              : `dns-sd exited (code ${code ?? "null"}, signal ${signal ?? "null"}).`,
          ),
        );
      }
      resolveExited();
    });
    let stderr = "";
    child.stderr?.on("data", (chunk: Buffer | string) => {
      if (stderr.length < 4_096) stderr += chunk.toString().slice(0, 4_096 - stderr.length);
    });
    return async () => {
      if (stopping) return exited;
      stopping = true;
      if (child.exitCode !== null || child.signalCode !== null) return;
      child.kill("SIGTERM");
      const forceKill = setTimeout(() => {
        if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
      }, killGraceMs);
      forceKill.unref?.();
      await exited;
      clearTimeout(forceKill);
    };
  };
};

/**
 * Publishes `_t3code._tcp` while the direct TLS listener is accepting
 * connections. Addresses are deliberately absent from TXT: Bonjour resolves
 * them over the interface (LAN, USB or AWDL) that reached this host.
 */
export const makeAdvertiser = Effect.fn("DirectBonjour.makeAdvertiser")(function* (input: {
  readonly getStatus: Effect.Effect<DirectTransportStatus.DirectTransportStatus>;
  readonly statusChanges: Stream.Stream<DirectTransportStatus.DirectTransportStatus>;
  readonly getLabel: Effect.Effect<string>;
  readonly environmentId: EnvironmentId;
  readonly settingsChanges?: Stream.Stream<unknown>;
  readonly advertise?: BonjourAdvertise;
  readonly setAdvertised?: (advertised: boolean) => Effect.Effect<void>;
  readonly retryDelay?: (attempt: number) => Duration.Duration;
  readonly hostname?: string;
}) {
  const platform = yield* HostProcess.Platform;
  const publish: BonjourAdvertise =
    input.advertise ??
    ((options) =>
      platform === "darwin" ? makeMacBonjourAdvertise()(options) : advertise(options));
  const lock = yield* Semaphore.make(1);
  const context = yield* Effect.context<never>();
  const retryDelayFor =
    input.retryDelay ??
    ((attempt: number) => Duration.millis(Math.min(30_000, 1_000 * 2 ** Math.min(attempt, 5))));
  let current:
    | {
        readonly key: string;
        readonly token: number;
        readonly stop: () => Promise<void>;
      }
    | undefined;
  let nextToken = 0;
  let startingToken: number | undefined;
  let retryAttempt = 0;
  let retryFiber: Fiber.Fiber<void, never> | undefined;
  let disposed = false;

  const stopAdvertisement = (advertisement: { readonly stop: () => Promise<void> }) =>
    Effect.tryPromise({
      try: () => Promise.resolve(advertisement.stop()),
      catch: (cause) => new BonjourAdvertiseError({ cause }),
    }).pipe(
      Effect.catchCause((cause) =>
        Effect.logWarning("Could not stop the previous Bonjour advertisement.", {
          cause: Cause.pretty(cause),
        }),
      ),
    );

  const stopCurrent = Effect.suspend(() => {
    const previous = current;
    current = undefined;
    return previous === undefined ? Effect.void : stopAdvertisement(previous);
  });

  const scheduleRetry = () => {
    if (disposed || retryFiber !== undefined) return;
    const delay = retryDelayFor(retryAttempt);
    retryAttempt += 1;
    retryFiber = Effect.runForkWith(context)(
      Effect.sleep(delay).pipe(
        Effect.tap(() =>
          Effect.sync(() => {
            retryFiber = undefined;
          }),
        ),
        Effect.andThen(reconcile),
      ),
    );
  };

  const handleAdvertisementError = Effect.fn("DirectBonjour.handleAdvertisementError")(function* (
    token: number,
    name: string,
    port: number,
    error: unknown,
  ) {
    const failed = yield* lock.withPermits(1)(
      Effect.sync(() => {
        if (disposed || current?.token !== token) return undefined;
        const previous = current;
        current = undefined;
        return previous;
      }),
    );
    if (failed === undefined) return;
    yield* Effect.logWarning("Bonjour advertisement reported an error.", {
      name,
      port,
      error: error instanceof Error ? error.message : String(error),
    });
    yield* stopAdvertisement(failed);
    yield* input.setAdvertised?.(false) ?? Effect.void;
    scheduleRetry();
  });

  const reconcile = Effect.gen(function* () {
    if (disposed) return;
    const status = yield* input.getStatus;
    const identity = status.listening ? status.identity : undefined;
    if (identity === undefined || status.port <= 0) {
      yield* stopCurrent;
      retryAttempt = 0;
      yield* input.setAdvertised?.(false) ?? Effect.void;
      return;
    }
    const label = yield* input.getLabel.pipe(Effect.orElseSucceed(() => ""));
    const name = bonjourServiceName(label);
    const key = [name, status.port, input.environmentId, identity.hostKeyFingerprint].join("\0");
    if (current?.key === key) return;
    yield* stopCurrent;
    const options = bonjourAdvertisementOptions({
      name,
      environmentId: input.environmentId,
      hostKeyFingerprint: identity.hostKeyFingerprint,
      port: status.port,
      ...(input.hostname === undefined ? {} : { hostname: input.hostname }),
    });
    const token = ++nextToken;
    let syncError: unknown;
    const recordError = (error: unknown) => {
      if (disposed) return;
      if (current?.token === token) {
        Effect.runForkWith(context)(handleAdvertisementError(token, name, status.port, error));
      } else if (startingToken === token && syncError === undefined) {
        syncError = error;
      }
    };
    startingToken = token;
    const started = yield* Effect.try({
      try: () => ({
        key,
        token,
        stop: publish({ ...options, onError: recordError }),
      }),
      catch: (cause) => new BonjourAdvertiseError({ cause }),
    }).pipe(
      Effect.catchCause((cause) =>
        Effect.logWarning("Could not advertise T3 Code over Bonjour.", {
          cause: Cause.pretty(cause),
        }).pipe(Effect.as(undefined)),
      ),
    );
    startingToken = undefined;
    if (started === undefined || syncError !== undefined) {
      if (started !== undefined) {
        yield* stopAdvertisement(started);
      }
      yield* input.setAdvertised?.(false) ?? Effect.void;
      scheduleRetry();
      return;
    }
    current = started;
    retryAttempt = 0;
    yield* Effect.logInfo("Advertising T3 Code over Bonjour.", {
      service: "_t3code._tcp",
      name,
      port: status.port,
    });
    yield* input.setAdvertised?.(true) ?? Effect.void;
  }).pipe(lock.withPermits(1));

  yield* reconcile;
  yield* input.statusChanges.pipe(
    // `advertised` is written by this service, so reacting to it would retry
    // immediately after withdrawing a failed publication instead of backing off.
    Stream.map((status) =>
      status.listening
        ? [
            status.port,
            status.identity?.hostKeyFingerprint ?? "",
            status.identity?.tlsPort ?? 0,
          ].join("\0")
        : "",
    ),
    Stream.changes,
    Stream.runForEach(() => reconcile),
    Effect.forkScoped,
  );
  if (input.settingsChanges !== undefined) {
    yield* input.settingsChanges.pipe(
      Stream.runForEach(() => reconcile),
      Effect.forkScoped,
    );
  }
  yield* Effect.addFinalizer(() =>
    Effect.gen(function* () {
      disposed = true;
      const pending = retryFiber;
      retryFiber = undefined;
      if (pending !== undefined) yield* Fiber.interrupt(pending);
      yield* lock.withPermits(1)(stopCurrent);
      yield* input.setAdvertised?.(false) ?? Effect.void;
    }),
  );
});

/** Starts the Bonjour advertisement in the server application scope. */
export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const status = yield* DirectTransportStatus.DirectTransportStatusService;
    const environment = yield* ServerEnvironment.ServerEnvironment;
    const settings = yield* Effect.serviceOption(ServerSettings.ServerSettingsService);
    const config = yield* ServerConfig.ServerConfig;
    if (config.directPort <= 0) return;
    const environmentId = yield* environment.getEnvironmentId;
    const hostname = yield* localBonjourHostname();
    const settingsChanges = Option.isSome(settings)
      ? yield* settings.value.subscribeChanges
      : undefined;
    yield* makeAdvertiser({
      getStatus: status.getStatus,
      statusChanges: status.statusChanges,
      getLabel: environment.getDescriptor.pipe(Effect.map((descriptor) => descriptor.label)),
      environmentId,
      ...(hostname === undefined ? {} : { hostname }),
      setAdvertised: status.setAdvertised,
      ...(settingsChanges === undefined ? {} : { settingsChanges }),
    });
  }),
);
