import { msg } from "gt-i18n";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Ref from "effect/Ref";
import * as Scope from "effect/Scope";
import * as SubscriptionRef from "effect/SubscriptionRef";

import { translatableDetail } from "../errors/translatable.ts";
import type * as Persistence from "../platform/persistence.ts";
import { discoveredServiceKey, type DiscoveredEnvironmentService } from "./discovery.ts";
import { ConnectionOnboarding } from "./onboarding.ts";
import * as EnvironmentRegistry from "./registry.ts";
import { entryHostKeyFingerprint } from "./routes.ts";
import { type ConnectionAttemptError, ConnectionTransientError } from "./model.ts";

/** A host a native Bonjour browser currently sees, and what this device has done about it. */
export interface NearbyEnvironmentCandidate {
  readonly service: DiscoveredEnvironmentService;
  readonly status: "available" | "pairing" | "paired" | "conflict" | "error";
  /** A wired host is trusted on sight; other transports wait for a tap. */
  readonly autoPairing: boolean;
  readonly error?: ConnectionAttemptError | Persistence.ConnectionPersistenceError;
}

/** Wired hosts pair the moment they appear, but a host that just refused waits before retrying. */
export const NEARBY_AUTO_PAIR_RETRY_MS = 30_000;

const alreadyPairingError = () =>
  new ConnectionTransientError({
    reason: "session-pending",
    ...translatableDetail(msg("This device is already pairing with that host.")),
    hop: "device",
  });

/**
 * Folds a scan into the previous list. A pairing in flight and a failure that is still inside its
 * retry window outrank what the scan alone would say.
 */
export function reconcileNearbyCandidates(input: {
  readonly services: ReadonlyArray<DiscoveredEnvironmentService>;
  readonly previous: ReadonlyArray<NearbyEnvironmentCandidate>;
  readonly pinnedFingerprint: (environmentId: EnvironmentId) => string | undefined;
  readonly retryAfterMs: ReadonlyMap<string, number>;
  readonly now: number;
}): ReadonlyArray<NearbyEnvironmentCandidate> {
  const unique = new Map<string, DiscoveredEnvironmentService>();
  for (const service of input.services) unique.set(discoveredServiceKey(service), service);
  const current = new Map(
    input.previous.map((candidate) => [discoveredServiceKey(candidate.service), candidate]),
  );
  return Array.from(unique, ([key, service]) => {
    const previous = current.get(key);
    const pinned = input.pinnedFingerprint(service.environmentId);
    const autoPairing = service.transport === "usb";
    if (pinned !== undefined && pinned !== service.hostKeyFingerprint) {
      return { service, status: "conflict", autoPairing } satisfies NearbyEnvironmentCandidate;
    }
    if (previous?.status === "pairing") return previous;
    if (pinned === service.hostKeyFingerprint) {
      return { service, status: "paired", autoPairing } satisfies NearbyEnvironmentCandidate;
    }
    if (
      previous?.status === "error" &&
      (!autoPairing || (input.retryAfterMs.get(key) ?? 0) > input.now)
    ) {
      return { ...previous, service, autoPairing };
    }
    return { service, status: "available", autoPairing } satisfies NearbyEnvironmentCandidate;
  });
}

function updateCandidate(
  state: SubscriptionRef.SubscriptionRef<ReadonlyArray<NearbyEnvironmentCandidate>>,
  key: string,
  update: (candidate: NearbyEnvironmentCandidate) => NearbyEnvironmentCandidate,
) {
  return SubscriptionRef.update(state, (candidates) =>
    candidates.map((candidate) =>
      discoveredServiceKey(candidate.service) === key ? update(candidate) : candidate,
    ),
  );
}

export class NearbyEnvironments extends Context.Service<
  NearbyEnvironments,
  {
    /** Every host the last scan found that this device has not paired with. */
    readonly state: SubscriptionRef.SubscriptionRef<ReadonlyArray<NearbyEnvironmentCandidate>>;
    /** Replaces the list from a scan; safe to call every few seconds with the same hosts. */
    readonly observe: (
      services: ReadonlyArray<DiscoveredEnvironmentService>,
    ) => Effect.Effect<void>;
    /**
     * Pairs with one nearby host. Wired hosts are paired by `observe` without a tap; a tap on any
     * host retries a failure immediately.
     */
    readonly pair: (
      service: DiscoveredEnvironmentService,
    ) => Effect.Effect<
      EnvironmentId,
      ConnectionAttemptError | Persistence.ConnectionPersistenceError
    >;
  }
>()("@t3tools/client-runtime/connection/nearby/NearbyEnvironments") {}

/** @public */
export const make = Effect.gen(function* () {
  const onboarding = yield* ConnectionOnboarding;
  const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
  const scope = yield* Scope.Scope;
  const state = yield* SubscriptionRef.make<ReadonlyArray<NearbyEnvironmentCandidate>>([]);
  const pairingKeys = yield* Ref.make(new Set<string>());
  const retryAfterMs = yield* Ref.make(new Map<string, number>());

  const attemptPair = Effect.fn("clientRuntime.connection.nearby.attemptPair")(function* (
    service: DiscoveredEnvironmentService,
    auto: boolean,
  ) {
    const key = discoveredServiceKey(service);
    const acquired = yield* Ref.modify(pairingKeys, (keys): readonly [boolean, Set<string>] =>
      keys.has(key) ? [false, keys] : [true, new Set(keys).add(key)],
    );
    if (!acquired) return yield* alreadyPairingError();
    return yield* Effect.gen(function* () {
      yield* updateCandidate(state, key, (candidate) => ({
        service: candidate.service,
        status: "pairing",
        autoPairing: candidate.autoPairing,
      }));
      return yield* onboarding.pairNearby({ service });
    }).pipe(
      Effect.tap(() =>
        updateCandidate(state, key, (candidate) => ({
          service: candidate.service,
          status: "paired",
          autoPairing: candidate.autoPairing,
        })),
      ),
      Effect.tapError((error) =>
        Effect.gen(function* () {
          yield* updateCandidate(state, key, (candidate) => ({
            service: candidate.service,
            status: "error",
            autoPairing: candidate.autoPairing,
            error,
          }));
          if (auto) {
            const retryAt = (yield* Clock.currentTimeMillis) + NEARBY_AUTO_PAIR_RETRY_MS;
            yield* Ref.update(retryAfterMs, (values) => new Map(values).set(key, retryAt));
          }
        }),
      ),
      Effect.ensuring(
        Ref.update(pairingKeys, (keys) => {
          const next = new Set(keys);
          next.delete(key);
          return next;
        }),
      ),
    );
  });

  const pair = (service: DiscoveredEnvironmentService) => attemptPair(service, false);

  const observe = Effect.fn("clientRuntime.connection.nearby.observe")(function* (
    services: ReadonlyArray<DiscoveredEnvironmentService>,
  ) {
    const now = yield* Clock.currentTimeMillis;
    const entries = yield* SubscriptionRef.get(registry.entries);
    const retryAt = yield* Ref.get(retryAfterMs);

    yield* SubscriptionRef.update(state, (previous) =>
      reconcileNearbyCandidates({
        services,
        previous,
        pinnedFingerprint: (environmentId) => {
          const entry = entries.get(environmentId);
          return entry === undefined ? undefined : entryHostKeyFingerprint(entry);
        },
        retryAfterMs: retryAt,
        now,
      }),
    );

    const candidates = yield* SubscriptionRef.get(state);
    for (const candidate of candidates) {
      if (!candidate.autoPairing || candidate.status !== "available") continue;
      const key = discoveredServiceKey(candidate.service);
      if ((yield* Ref.get(pairingKeys)).has(key)) continue;
      yield* attemptPair(candidate.service, true).pipe(Effect.ignore, Effect.forkIn(scope));
    }
  });

  return NearbyEnvironments.of({ state, observe, pair });
});

export const layer = Layer.effect(NearbyEnvironments, make);
