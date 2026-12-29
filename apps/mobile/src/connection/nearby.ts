import { createNearbyEnvironmentsAtoms } from "@t3tools/client-runtime/state/nearby-environments";

import { connectionAtomRuntime } from "./runtime";

export const nearbyEnvironments = createNearbyEnvironmentsAtoms(connectionAtomRuntime);
