import { DEFAULT_HOSTED_APP_URL } from "@t3tools/shared/connectAuth";
import { afterEach, expect, it, vi } from "vite-plus/test";

import appleAppSiteAssociation from "../web/public/.well-known/apple-app-site-association.json";
import assetLinks from "../web/public/.well-known/assetlinks.json";

// Keep config parsing independent of local env files and build credentials.
vi.mock("../../scripts/lib/public-config.ts", () => ({
  loadRepoEnv: () => ({
    APP_VARIANT: process.env.APP_VARIANT,
    ...(process.env.T3CODE_MOBILE_UPDATES_URL
      ? { T3CODE_MOBILE_UPDATES_URL: process.env.T3CODE_MOBILE_UPDATES_URL }
      : {}),
    ...(process.env.T3CODE_MOBILE_EXPO_PROJECT_ID
      ? { T3CODE_MOBILE_EXPO_PROJECT_ID: process.env.T3CODE_MOBILE_EXPO_PROJECT_ID }
      : {}),
    ...(process.env.T3CODE_MOBILE_EXPO_OWNER
      ? { T3CODE_MOBILE_EXPO_OWNER: process.env.T3CODE_MOBILE_EXPO_OWNER }
      : {}),
    ...(process.env.T3CODE_MOBILE_UPDATES_ENABLED
      ? { T3CODE_MOBILE_UPDATES_ENABLED: process.env.T3CODE_MOBILE_UPDATES_ENABLED }
      : {}),
  }),
}));

afterEach(() => {
  vi.unstubAllEnvs();
});

async function loadConfig(variant: string | undefined) {
  vi.resetModules();
  vi.stubEnv("APP_VARIANT", variant);
  return (await import("./app.config.ts")).default;
}

it.each(["prod"])("rejects APP_VARIANT=%j before selecting production IDs", async (value) => {
  await expect(loadConfig(value)).rejects.toThrow(
    "APP_VARIANT must be development, preview, or production.",
  );
});

it.each([
  [undefined, "com.t3tools.t3code"],
  ["production", "com.t3tools.t3code"],
])("keeps the iOS and Android identifiers for APP_VARIANT=%j", async (value, identifier) => {
  const config = await loadConfig(value);
  expect(config.ios?.bundleIdentifier).toBe(identifier);
  expect(config.android?.package).toBe(identifier);
  // Copied thread links open this app only while app.t3.codes lists it.
  const host = new URL(DEFAULT_HOSTED_APP_URL).host;
  expect(config.ios?.associatedDomains).toContain(`applinks:${host}`);
  expect(appleAppSiteAssociation.applinks.details[0]?.appIDs).toContain(
    `${config.ios?.appleTeamId}.${identifier}`,
  );
  expect(config.android?.intentFilters?.[0]?.data).toEqual([
    { scheme: "https", host, pathPrefix: "/threads/" },
  ]);
  expect(assetLinks.map((link) => link.target.package_name)).toContain(identifier);
});

it("announces Bonjour and disables OTA when no fork Expo project is configured", async () => {
  const config = await loadConfig(undefined);
  expect(config.ios?.infoPlist?.NSBonjourServices).toEqual(["_t3code._tcp"]);
  expect(config.ios?.infoPlist?.NSLocalNetworkUsageDescription).toMatch(/local network/);
  expect(config.ios?.infoPlist?.NSLocalNetworkUsageDescription).toMatch(/USB/);
  expect(config.ios?.infoPlist?.NSLocalNetworkUsageDescription).toMatch(/peer-to-peer/);
  expect(config.updates?.enabled).toBe(false);
  expect(config.updates?.url).toBeUndefined();
  expect(config.extra?.eas?.projectId).toBeUndefined();
  expect(config.owner).toBeUndefined();
});

it("enables OTA only for the explicitly configured Expo project", async () => {
  vi.stubEnv(
    "T3CODE_MOBILE_UPDATES_URL",
    "https://u.expo.dev/11111111-2222-3333-4444-555555555555",
  );
  vi.stubEnv("T3CODE_MOBILE_EXPO_PROJECT_ID", "11111111-2222-3333-4444-555555555555");
  vi.stubEnv("T3CODE_MOBILE_EXPO_OWNER", "fork-owner");
  const config = await loadConfig(undefined);
  expect(config.updates?.enabled).toBe(true);
  expect(config.updates?.url).toBe("https://u.expo.dev/11111111-2222-3333-4444-555555555555");
  expect(config.extra?.eas?.projectId).toBe("11111111-2222-3333-4444-555555555555");
  expect(config.owner).toBe("fork-owner");
});

it("keeps the configured OTA feed disabled when T3CODE_MOBILE_UPDATES_ENABLED=0", async () => {
  vi.stubEnv(
    "T3CODE_MOBILE_UPDATES_URL",
    "https://u.expo.dev/11111111-2222-3333-4444-555555555555",
  );
  vi.stubEnv("T3CODE_MOBILE_EXPO_PROJECT_ID", "11111111-2222-3333-4444-555555555555");
  vi.stubEnv("T3CODE_MOBILE_UPDATES_ENABLED", "0");
  const config = await loadConfig(undefined);
  expect(config.updates?.enabled).toBe(false);
  expect(config.updates?.url).toBeUndefined();
});

it("rejects a partial or insecure OTA configuration", async () => {
  vi.stubEnv(
    "T3CODE_MOBILE_UPDATES_URL",
    "https://u.expo.dev/11111111-2222-3333-4444-555555555555",
  );
  await expect(loadConfig(undefined)).rejects.toThrow(
    "T3CODE_MOBILE_UPDATES_URL and T3CODE_MOBILE_EXPO_PROJECT_ID must be configured together.",
  );
  vi.stubEnv("T3CODE_MOBILE_EXPO_PROJECT_ID", "11111111-2222-3333-4444-555555555555");
  vi.stubEnv("T3CODE_MOBILE_UPDATES_URL", "http://u.expo.dev/11111111-2222-3333-4444-555555555555");
  await expect(loadConfig(undefined)).rejects.toThrow(
    "T3CODE_MOBILE_UPDATES_URL must be a valid HTTPS URL without credentials.",
  );
});
