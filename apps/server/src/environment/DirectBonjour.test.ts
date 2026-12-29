// oxlint-disable effecttsgo/node-builtin-import -- Fake dns-sd child processes and EventEmitters for the advertisement lifecycle tests.
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { EnvironmentTransportIdentity } from "@t3tools/contracts/environment";
import { it } from "@effect/vitest";
import type * as NodeChildProcess from "node:child_process";
import * as NodeEvents from "node:events";
import { afterEach, describe, expect, vi } from "vite-plus/test";
import * as Duration from "effect/Duration";
import * as Exit from "effect/Exit";
import * as Effect from "effect/Effect";
import * as Scope from "effect/Scope";
import * as SubscriptionRef from "effect/SubscriptionRef";

import {
  bonjourAdvertisementOptions,
  bonjourServiceName,
  macBonjourAdvertisementArguments,
  makeAdvertiser,
  makeMacBonjourAdvertise,
} from "./DirectBonjour.ts";
import * as DirectTransportStatus from "./DirectTransportStatus.ts";

const ENVIRONMENT_ID = EnvironmentId.make("environment-1");
const IDENTITY: EnvironmentTransportIdentity = {
  hostKeyFingerprint: "a".repeat(64),
  certificateFingerprint: "b".repeat(64),
  tlsPort: 7455,
};

afterEach(() => {
  vi.useRealTimers();
});

describe("DirectBonjour", () => {
  it("publishes only identity and protocol details, never a directory or token", () => {
    expect(
      bonjourAdvertisementOptions({
        name: bonjourServiceName("Studio Mac"),
        environmentId: ENVIRONMENT_ID,
        hostKeyFingerprint: IDENTITY.hostKeyFingerprint,
        port: 7455,
      }),
    ).toEqual({
      name: "T3 Code (Studio Mac)",
      type: "t3code",
      protocol: "tcp",
      port: 7455,
      txt: {
        v: "1",
        env: ENVIRONMENT_ID,
        hk: IDENTITY.hostKeyFingerprint,
        tls: "1",
      },
    });
  });

  it("publishes on macOS LAN, USB and peer-to-peer interfaces with an argv-only command", () => {
    expect(
      macBonjourAdvertisementArguments(
        bonjourAdvertisementOptions({
          name: "T3 Code (Studio Mac)",
          environmentId: ENVIRONMENT_ID,
          hostKeyFingerprint: IDENTITY.hostKeyFingerprint,
          port: 7455,
        }),
      ),
    ).toEqual([
      "-includep2p",
      "-includeAWDL",
      "-R",
      "T3 Code (Studio Mac)",
      "_t3code._tcp",
      "local.",
      "7455",
      "v=1",
      `env=${ENVIRONMENT_ID}`,
      `hk=${IDENTITY.hostKeyFingerprint}`,
      "tls=1",
    ]);
  });

  it("gracefully stops dns-sd and escalates if it does not exit", async () => {
    vi.useFakeTimers();
    class FakeProcess extends NodeEvents.EventEmitter {
      exitCode: number | null = null;
      signalCode: NodeJS.Signals | null = null;
      stderr = new NodeEvents.EventEmitter();
      readonly kills: Array<NodeJS.Signals | undefined> = [];
      kill(signal?: NodeJS.Signals) {
        this.kills.push(signal);
        return true;
      }
    }
    const child = new FakeProcess();
    const advertise = makeMacBonjourAdvertise(
      (() => child) as unknown as typeof NodeChildProcess.spawn,
      100,
    );
    const stop = advertise({
      ...bonjourAdvertisementOptions({
        name: "T3 Code",
        environmentId: ENVIRONMENT_ID,
        hostKeyFingerprint: IDENTITY.hostKeyFingerprint,
        port: 7455,
      }),
    });

    const stopped = stop();
    expect(child.kills).toEqual(["SIGTERM"]);
    await vi.advanceTimersByTimeAsync(100);
    expect(child.kills).toEqual(["SIGTERM", "SIGKILL"]);
    child.signalCode = "SIGKILL";
    child.emit("exit", null, "SIGKILL");
    await stopped;
    expect(child.kills).toEqual(["SIGTERM", "SIGKILL"]);
  });

  it("reports an unexpected dns-sd exit and does not signal an exited process", async () => {
    class FakeProcess extends NodeEvents.EventEmitter {
      exitCode: number | null = null;
      signalCode: NodeJS.Signals | null = null;
      stderr = new NodeEvents.EventEmitter();
      readonly kills: Array<NodeJS.Signals | undefined> = [];
      kill(signal?: NodeJS.Signals) {
        this.kills.push(signal);
        return true;
      }
    }
    const child = new FakeProcess();
    const onError = vi.fn();
    const stop = makeMacBonjourAdvertise((() => child) as unknown as typeof NodeChildProcess.spawn)(
      {
        ...bonjourAdvertisementOptions({
          name: "T3 Code",
          environmentId: ENVIRONMENT_ID,
          hostKeyFingerprint: IDENTITY.hostKeyFingerprint,
          port: 7455,
        }),
        onError,
      },
    );

    child.stderr.emit("data", Buffer.from("mDNS unavailable"));
    child.exitCode = 1;
    child.emit("exit", 1, null);
    expect(onError).toHaveBeenCalledWith(new Error("mDNS unavailable"));
    await stop();
    expect(child.kills).toEqual([]);
  });

  it.effect(
    "starts after TLS listens, republishes on identity/port changes, and stops with its scope",
    () =>
      Effect.gen(function* () {
        const statusRef = yield* SubscriptionRef.make(DirectTransportStatus.initialStatus(7455));
        const scope = yield* Scope.make();
        let stopped = 0;
        const calls: string[] = [];
        const advertised: boolean[] = [];
        let resolveFirstPublish!: () => void;
        let resolveSecondPublish!: () => void;
        const firstPublish = new Promise<void>((resolve) => {
          resolveFirstPublish = resolve;
        });
        const secondPublish = new Promise<void>((resolve) => {
          resolveSecondPublish = resolve;
        });
        const fiber = yield* makeAdvertiser({
          getStatus: SubscriptionRef.get(statusRef),
          statusChanges: SubscriptionRef.changes(statusRef),
          getLabel: Effect.succeed("Studio Mac"),
          environmentId: ENVIRONMENT_ID,
          setAdvertised: (value) =>
            Effect.sync(() => {
              advertised.push(value);
            }),
          advertise: (options) => {
            calls.push(options.name);
            if (calls.length === 1) resolveFirstPublish();
            if (calls.length === 2) resolveSecondPublish();
            return async () => {
              stopped += 1;
            };
          },
        }).pipe(Effect.provideService(Scope.Scope, scope), Effect.forkIn(scope));

        expect(calls).toEqual([]);
        yield* SubscriptionRef.set(statusRef, {
          listening: true,
          advertised: false,
          host: "::",
          port: 7455,
          identity: IDENTITY,
        });
        yield* Effect.promise(() => firstPublish);
        expect(calls).toEqual(["T3 Code (Studio Mac)"]);
        expect(advertised).toEqual([true]);

        yield* SubscriptionRef.set(statusRef, {
          listening: true,
          advertised: false,
          host: "::",
          port: 7456,
          identity: IDENTITY,
        });
        yield* Effect.promise(() => secondPublish);
        expect(calls).toEqual(["T3 Code (Studio Mac)", "T3 Code (Studio Mac)"]);
        expect(stopped).toBe(1);
        expect(advertised).toEqual([true, true]);

        yield* Scope.close(scope, Exit.void);
        expect(stopped).toBe(2);
        expect(advertised).toEqual([true, true, false]);
        void fiber;
      }),
  );

  it.effect("reports discovery unavailable when Bonjour publication fails", () =>
    Effect.gen(function* () {
      const statusRef = yield* SubscriptionRef.make({
        ...DirectTransportStatus.initialStatus(7455),
        listening: true,
        host: "::",
        identity: IDENTITY,
      });
      const advertised: boolean[] = [];
      yield* makeAdvertiser({
        getStatus: SubscriptionRef.get(statusRef),
        statusChanges: SubscriptionRef.changes(statusRef),
        getLabel: Effect.succeed("Studio Mac"),
        environmentId: ENVIRONMENT_ID,
        setAdvertised: (value) =>
          Effect.sync(() => {
            advertised.push(value);
          }),
        advertise: () => {
          throw new Error("mDNS unavailable");
        },
      });
      expect(advertised).toEqual([false]);
    }),
  );

  it.effect("withdraws an advertisement that fails later and retries it", () =>
    Effect.gen(function* () {
      const statusRef = yield* SubscriptionRef.make({
        ...DirectTransportStatus.initialStatus(7455),
        listening: true,
        host: "::",
        identity: IDENTITY,
      });
      const advertised: boolean[] = [];
      const errorCallbacks: Array<(error: unknown) => void> = [];
      let resolveFirstPublished!: () => void;
      const firstPublished = new Promise<void>((resolve) => {
        resolveFirstPublished = resolve;
      });
      let resolveWithdrawn!: () => void;
      const withdrawn = new Promise<void>((resolve) => {
        resolveWithdrawn = resolve;
      });
      let resolveRetried!: () => void;
      const retried = new Promise<void>((resolve) => {
        resolveRetried = resolve;
      });
      const scope = yield* Scope.make();
      yield* makeAdvertiser({
        getStatus: SubscriptionRef.get(statusRef),
        statusChanges: SubscriptionRef.changes(statusRef),
        getLabel: Effect.succeed("Studio Mac"),
        environmentId: ENVIRONMENT_ID,
        retryDelay: () => Duration.zero,
        setAdvertised: (value) =>
          Effect.sync(() => {
            advertised.push(value);
            if (!value) resolveWithdrawn();
          }),
        advertise: (options) => {
          errorCallbacks.push(options.onError ?? (() => {}));
          if (errorCallbacks.length === 1) resolveFirstPublished();
          if (errorCallbacks.length === 2) resolveRetried();
          return async () => {};
        },
      }).pipe(Effect.provideService(Scope.Scope, scope), Effect.forkIn(scope));

      yield* Effect.promise(() => firstPublished);
      expect(advertised).toEqual([true]);

      errorCallbacks[0]!(new Error("mDNS lost"));
      yield* Effect.promise(() => withdrawn);
      yield* Effect.promise(() => retried);
      expect(advertised).toEqual([true, false, true]);
      expect(errorCallbacks).toHaveLength(2);
      yield* Scope.close(scope, Exit.void);
    }),
  );

  it.effect("ignores an error reported by a replaced advertisement", () =>
    Effect.gen(function* () {
      const statusRef = yield* SubscriptionRef.make({
        ...DirectTransportStatus.initialStatus(7455),
        listening: true,
        host: "::",
        identity: IDENTITY,
      });
      const advertised: boolean[] = [];
      const errorCallbacks: Array<(error: unknown) => void> = [];
      let resolveFirstPublished!: () => void;
      const firstPublished = new Promise<void>((resolve) => {
        resolveFirstPublished = resolve;
      });
      let resolveSecondPublished!: () => void;
      const secondPublished = new Promise<void>((resolve) => {
        resolveSecondPublished = resolve;
      });
      const scope = yield* Scope.make();
      yield* makeAdvertiser({
        getStatus: SubscriptionRef.get(statusRef),
        statusChanges: SubscriptionRef.changes(statusRef),
        getLabel: Effect.succeed("Studio Mac"),
        environmentId: ENVIRONMENT_ID,
        retryDelay: () => Duration.zero,
        setAdvertised: (value) =>
          Effect.sync(() => {
            advertised.push(value);
          }),
        advertise: (options) => {
          errorCallbacks.push(options.onError ?? (() => {}));
          if (errorCallbacks.length === 1) resolveFirstPublished();
          if (errorCallbacks.length === 2) resolveSecondPublished();
          return async () => {};
        },
      }).pipe(Effect.provideService(Scope.Scope, scope), Effect.forkIn(scope));

      yield* Effect.promise(() => firstPublished);
      yield* SubscriptionRef.set(statusRef, {
        listening: true,
        advertised: false,
        host: "::",
        port: 7456,
        identity: IDENTITY,
      });
      yield* Effect.promise(() => secondPublished);
      expect(advertised).toEqual([true, true]);

      errorCallbacks[0]!(new Error("stale advertisement error"));
      expect(advertised).toEqual([true, true]);
      expect(errorCallbacks).toHaveLength(2);
      yield* Scope.close(scope, Exit.void);
    }),
  );
});
