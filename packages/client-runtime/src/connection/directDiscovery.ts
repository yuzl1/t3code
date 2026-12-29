import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Stream from "effect/Stream";

import type { ScannedEnvironmentService } from "./discovery.ts";

export interface DirectDiscoverySourceService {
  /** Returns the hosts a native Bonjour browser currently sees. */
  readonly scan: Effect.Effect<ReadonlyArray<ScannedEnvironmentService>>;
  /** Emits when the network path or app foreground changes and cached proofs must be dropped. */
  readonly changes?: Stream.Stream<void>;
}

/** Native discovery is supplied by desktop and mobile; browsers without it see no hosts. */
export class DirectDiscoverySource extends Context.Reference<DirectDiscoverySourceService>(
  "@t3tools/client-runtime/connection/directDiscovery/DirectDiscoverySource",
  {
    defaultValue: () => ({
      scan: Effect.succeed([]),
    }),
  },
) {}
