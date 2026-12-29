import * as ExpoCrypto from "expo-crypto";

import { installGlobalCrypto } from "./crypto-global";

installGlobalCrypto(
  globalThis,
  (bytes) => {
    ExpoCrypto.getRandomValues(bytes);
  },
  ExpoCrypto.randomUUID,
);
