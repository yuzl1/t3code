import type { EnvironmentTransportIdentity } from "@t3tools/contracts/environment";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Stream from "effect/Stream";
import * as SubscriptionRef from "effect/SubscriptionRef";

import * as ServerConfig from "../config.ts";

export interface DirectTransportStatus {
  readonly listening: boolean;
  readonly advertised: boolean;
  readonly host: string | undefined;
  readonly port: number;
  readonly identity: EnvironmentTransportIdentity | undefined;
}

export class DirectTransportStatusService extends Context.Service<
  DirectTransportStatusService,
  {
    readonly getStatus: Effect.Effect<DirectTransportStatus>;
    readonly statusChanges: Stream.Stream<DirectTransportStatus>;
    readonly setStatus: (status: Omit<DirectTransportStatus, "advertised">) => Effect.Effect<void>;
    readonly setAdvertised: (advertised: boolean) => Effect.Effect<void>;
  }
>()("t3/environment/DirectTransportStatus/DirectTransportStatusService") {}

export const initialStatus = (port: number): DirectTransportStatus => ({
  listening: false,
  advertised: false,
  host: undefined,
  port,
  identity: undefined,
});

const make = Effect.fn("DirectTransportStatus.make")(function* (port: number) {
  const ref = yield* SubscriptionRef.make(initialStatus(port));
  return DirectTransportStatusService.of({
    getStatus: SubscriptionRef.get(ref),
    statusChanges: SubscriptionRef.changes(ref),
    setStatus: Effect.fn("DirectTransportStatusService.setStatus")(function* (status) {
      yield* SubscriptionRef.update(ref, (current) => ({
        ...status,
        advertised:
          current.advertised &&
          current.listening === status.listening &&
          current.port === status.port &&
          current.identity?.hostKeyFingerprint === status.identity?.hostKeyFingerprint &&
          current.identity?.tlsPort === status.identity?.tlsPort,
      }));
    }),
    setAdvertised: Effect.fn("DirectTransportStatusService.setAdvertised")(function* (
      advertised: boolean,
    ) {
      yield* SubscriptionRef.update(ref, (current) =>
        current.advertised === advertised ? current : { ...current, advertised },
      );
    }),
  });
});

export const layer = Layer.effect(
  DirectTransportStatusService,
  Effect.gen(function* () {
    const config = yield* ServerConfig.ServerConfig;
    return yield* make(config.directPort);
  }),
);
