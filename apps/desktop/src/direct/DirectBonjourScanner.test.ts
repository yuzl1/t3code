// oxlint-disable effecttsgo/node-builtin-import -- This test mocks dns-sd child processes directly.
import * as NodeEvents from "node:events";
import type * as NodeChildProcess from "node:child_process";

import { describe, expect, it } from "vite-plus/test";

import {
  DIRECT_BONJOUR_SERVICE_TYPE,
  buildDirectDiscoveryServices,
  isVirtualNetworkInterface,
  macBonjourLookupArguments,
  macBonjourZoneArguments,
  parseMacAddressLookup,
  parseMacBonjourZone,
  parseMacNetworkInterfaces,
  runMacCommand,
  transportForNetworkInterface,
} from "./DirectBonjourScanner.ts";

describe("macOS Bonjour scanner parsing", () => {
  it("parses dns-sd zone files, escaped instance names and TXT records", () => {
    const output = `
_t3code._tcp                                    PTR     T3\\032Test._t3code._tcp
T3\\032Test._t3code._tcp                         SRV     0 0 7455 MacBook-Pro.local. ; Replace with unicast FQDN of target host
T3\\032Test._t3code._tcp.local.                  TXT     "v=1" "env=test" "hk=abc" "tls=1" "host=MacBook-Pro.local"
Other-Mac._t3code._tcp.local.                    SRV     0 0 7456 Other-Mac.local.
Other-Mac._t3code._tcp                           TXT     "v=1" "env=other"
`;
    expect(parseMacBonjourZone(output)).toEqual([
      {
        name: "T3 Test",
        host: "MacBook-Pro.local",
        port: 7455,
        txt: {
          v: "1",
          env: "test",
          hk: "abc",
          tls: "1",
          host: "MacBook-Pro.local",
        },
      },
      {
        name: "Other-Mac",
        host: "Other-Mac.local",
        port: 7456,
        txt: { v: "1", env: "other" },
      },
    ]);
  });

  it("parses real dns-sd -G v4v6 columns and strips address scopes", () => {
    const output = `DATE: ---Tue 29 Dec 2026---
 8:54:52.363  ...STARTING...
Timestamp     A/R  Flags         IF  Hostname                               Address                                      TTL
 8:54:52.364  Add  40000003      16  MacBook-Pro.local.                     FE80:0000:0000:0000:10F0:2C7A:FF52:9243%en0  4500
 8:54:52.365  Add  40000002      16  MacBook-Pro.local.                     10.10.10.211                                4500
 8:54:52.366  Add  40000003      -1  localhost.                             0000:0000:0000:0000:0000:0000:0000:0001%<0>  1
 8:54:52.367  Add  40000003      18  MacBook-Pro.local.                     FE80:0000:0000:0000:6882:6EFF:FEEA:08DD%awdl0  4500
 8:54:52.368  Rmv  40000003      16  MacBook-Pro.local.                     10.10.10.211                                0
 8:54:52.369  No Such Record`;
    expect(parseMacAddressLookup(output)).toEqual([
      {
        interfaceIndex: 16,
        host: "macbook-pro.local",
        address: "FE80:0000:0000:0000:10F0:2C7A:FF52:9243",
      },
      {
        interfaceIndex: 16,
        host: "macbook-pro.local",
        address: "10.10.10.211",
      },
      {
        interfaceIndex: -1,
        host: "localhost",
        address: "0000:0000:0000:0000:0000:0000:0000:0001",
      },
      {
        interfaceIndex: 18,
        host: "macbook-pro.local",
        address: "FE80:0000:0000:0000:6882:6EFF:FEEA:08DD",
      },
      {
        interfaceIndex: 16,
        host: "macbook-pro.local",
        address: "10.10.10.211",
      },
    ]);
  });

  it("classifies Wi-Fi, USB/Thunderbolt, AWDL and virtual interfaces", () => {
    const interfaces =
      parseMacNetworkInterfaces(`en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500 index 16
\ttype: Wi-Fi
\tagent domain:Skywalk type:NetIf flags:0xa443
en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500 index 4
\ttype: USB Ethernet
awdl0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500 index 18
\ttype: Wi-Fi
\tagent domain:com.apple.wifip2pd type:AWDL flags:0x203
utun8: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380 index 31
\tagent domain:NetworkExtension type:VPN flags:0xf`);
    expect(interfaces.map((item) => [item.name, transportForNetworkInterface(item)])).toEqual([
      ["en0", "lan"],
      ["en5", "usb"],
      ["awdl0", "awdl"],
      ["utun8", null],
    ]);
    expect(isVirtualNetworkInterface("awdl0")).toBe(false);
    expect(isVirtualNetworkInterface("anpi0")).toBe(true);
    expect(isVirtualNetworkInterface("llw0")).toBe(true);
    expect(isVirtualNetworkInterface("tailscale0")).toBe(true);
    expect(isVirtualNetworkInterface("en9")).toBe(false);
  });
});

describe("macOS direct discovery routes", () => {
  const interfaces = [
    { name: "en0", index: 16, type: "Wi-Fi", flags: "UP", agentTypes: [] },
    { name: "en5", index: 7, type: "USB Ethernet", flags: "UP", agentTypes: [] },
    {
      name: "awdl0",
      index: 18,
      type: "Wi-Fi",
      flags: "UP",
      agentTypes: ["AWDL"],
    },
  ] as const;
  const instance = {
    name: "T3 Code (Studio Mac)",
    host: "MacBook-Pro.local",
    port: 7455,
    txt: {
      v: "1",
      env: "environment-1",
      hk: "a".repeat(64),
      tls: "1",
      host: "studio-mac.local",
    },
  };
  const addresses = [
    { host: "macbook-pro.local", interfaceIndex: 16, address: "10.10.10.211" },
    { host: "macbook-pro.local", interfaceIndex: 16, address: "169.254.10.20" },
    { host: "macbook-pro.local", interfaceIndex: 7, address: "169.254.35.2" },
    {
      host: "macbook-pro.local",
      interfaceIndex: 18,
      address: "FE80:0000:0000:0000:6882:6EFF:FEEA:08DD",
    },
  ];

  it("emits one route per link while keeping the stable advertised hostname", () => {
    const services = buildDirectDiscoveryServices({
      instances: [instance],
      addresses,
      interfaces,
    });
    expect(services).toEqual([
      {
        name: "T3 Code (Studio Mac)",
        serviceType: DIRECT_BONJOUR_SERVICE_TYPE,
        serviceDomain: "local.",
        serviceInterface: "en0",
        connectAddress: "10.10.10.211",
        host: "studio-mac.local",
        port: 7455,
        txt: instance.txt,
        transport: "lan",
      },
      {
        name: "T3 Code (Studio Mac)",
        serviceType: DIRECT_BONJOUR_SERVICE_TYPE,
        serviceDomain: "local.",
        serviceInterface: "en5",
        connectAddress: "169.254.35.2",
        host: "studio-mac.local",
        port: 7455,
        txt: instance.txt,
        transport: "usb",
      },
      {
        name: "T3 Code (Studio Mac)",
        serviceType: DIRECT_BONJOUR_SERVICE_TYPE,
        serviceDomain: "local.",
        serviceInterface: "awdl0",
        connectAddress: "FE80:0000:0000:0000:6882:6EFF:FEEA:08DD%awdl0",
        host: "studio-mac.local",
        port: 7455,
        txt: instance.txt,
        transport: "awdl",
      },
    ]);
  });

  it("fails closed without an AWDL link-local address and falls back from an invalid TXT host", () => {
    const services = buildDirectDiscoveryServices({
      instances: [{ ...instance, txt: { ...instance.txt, host: "127.0.0.1" } }],
      addresses: addresses.filter((item) => item.interfaceIndex !== 18),
      interfaces,
    });
    expect(services.map((item) => item.transport)).toEqual(["lan", "usb"]);
    expect(services.every((item) => item.host === "MacBook-Pro.local")).toBe(true);
  });
});

describe("macOS command helpers", () => {
  it("builds argv-only dns-sd arguments", () => {
    expect(macBonjourZoneArguments()).toEqual([
      "-includep2p",
      "-includeAWDL",
      "-t",
      "2",
      "-Z",
      "_t3code._tcp",
      "local.",
    ]);
    expect(macBonjourLookupArguments("MacBook-Pro.local.")).toEqual([
      "-includep2p",
      "-includeAWDL",
      "-t",
      "2",
      "-G",
      "v4v6",
      "MacBook-Pro.local.",
    ]);
  });

  it("captures bounded child output and resolves with its exit code", async () => {
    class FakeProcess extends NodeEvents.EventEmitter {
      stdout = new NodeEvents.EventEmitter();
      stderr = new NodeEvents.EventEmitter();
      exitCode: number | null = null;
      signalCode: NodeJS.Signals | null = null;
      kill() {
        return true;
      }
    }
    const child = new FakeProcess();
    const spawnProcess = (() => {
      queueMicrotask(() => {
        child.stdout.emit("data", Buffer.from("Address\n127.0.0.1\n"));
        child.stderr.emit("data", Buffer.from("note"));
        child.exitCode = 0;
        child.emit("close", 0);
      });
      return child;
    }) as unknown as typeof NodeChildProcess.spawn;
    await expect(
      runMacCommand("/usr/bin/dns-sd", ["-G", "v4v6"], 1_000, spawnProcess),
    ).resolves.toEqual({
      stdout: "Address\n127.0.0.1\n",
      stderr: "note",
      exitCode: 0,
    });
  });
});
