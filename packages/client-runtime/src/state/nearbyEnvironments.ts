import * as Effect from "effect/Effect";
import * as Stream from "effect/Stream";
import * as SubscriptionRef from "effect/SubscriptionRef";
import * as AsyncResult from "effect/reactivity/AsyncResult";
import * as Atom from "effect/reactivity/Atom";

import {
  discoveredServiceKey,
  type DiscoveredEnvironmentService,
} from "../connection/discovery.ts";
import * as NearbyEnvironments from "../connection/nearby.ts";
import { createRuntimeCommand } from "./runtime.ts";

const EMPTY_CANDIDATES: ReadonlyArray<NearbyEnvironments.NearbyEnvironmentCandidate> = [];

export function createNearbyEnvironmentsAtoms<R, E>(
  runtime: Atom.AtomRuntime<NearbyEnvironments.NearbyEnvironments | R, E>,
) {
  const stateAtom = runtime.atom(
    Stream.unwrap(
      NearbyEnvironments.NearbyEnvironments.pipe(
        Effect.map((nearby) => SubscriptionRef.changes(nearby.state)),
      ),
    ),
    { initialValue: EMPTY_CANDIDATES },
  );
  const stateValueAtom = Atom.make((get) =>
    AsyncResult.getOrElse(get(stateAtom), () => EMPTY_CANDIDATES),
  ).pipe(Atom.withLabel("nearby-environments-value"));
  const pair = createRuntimeCommand(runtime, {
    label: "nearby-environments:pair",
    concurrency: {
      mode: "singleFlight",
      key: (service: DiscoveredEnvironmentService) => discoveredServiceKey(service),
    },
    execute: (service: DiscoveredEnvironmentService) =>
      NearbyEnvironments.NearbyEnvironments.pipe(Effect.flatMap((nearby) => nearby.pair(service))),
  });

  return {
    stateAtom,
    stateValueAtom,
    pair,
  };
}
