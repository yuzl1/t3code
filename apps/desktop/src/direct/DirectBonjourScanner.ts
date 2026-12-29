// oxlint-disable effecttsgo/node-builtin-import, effecttsgo/global-timers -- Runs the macOS dns-sd browser as a bounded child process outside any Effect runtime.
import * as NodeChildProcess from "node:child_process";
import * as NodeNet from "node:net";

export type DirectDiscoveryTransport = "lan" | "usb" | "awdl";

export interface DirectDiscoveryService {
  readonly name: string;
  readonly serviceType: string;
  readonly serviceDomain?: string;
  readonly serviceInterface?: string;
  readonly connectAddress?: string;
  readonly host: string;
  readonly port: number;
  readonly txt: Readonly<Record<string, string>>;
  readonly transport: DirectDiscoveryTransport;
}

export interface MacBonjourInstance {
  readonly name: string;
  readonly host: string;
  readonly port: number;
  readonly txt: Readonly<Record<string, string>>;
}

export interface MacAddressRecord {
  readonly host: string;
  readonly address: string;
  readonly interfaceIndex: number;
}

export interface MacNetworkInterface {
  readonly name: string;
  readonly index: number;
  readonly type: string;
  readonly flags: string;
  readonly agentTypes: ReadonlyArray<string>;
}

export interface MacCommandResult {
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number | null;
}

export const DIRECT_BONJOUR_SERVICE_TYPE = "_t3code._tcp";
const MAX_CAPTURE_BYTES = 256 * 1024;

function decodeDnsPresentation(value: string): string {
  return value.replace(/\\([0-9]{3}|.)/gu, (_match, escaped: string) => {
    if (/^[0-9]{3}$/u.test(escaped)) {
      const code = Number.parseInt(escaped, 10);
      return code >= 0 && code <= 255 ? String.fromCharCode(code) : "";
    }
    return escaped;
  });
}

function parseTxtTokens(value: string): ReadonlyArray<string> {
  const tokens: Array<string> = [];
  let index = 0;
  while (index < value.length) {
    while (value[index] === " " || value[index] === "\t") index += 1;
    if (index >= value.length || value[index] === ";") break;
    if (value[index] === '"') {
      index += 1;
      let token = "";
      while (index < value.length && value[index] !== '"') {
        if (value[index] === "\\" && index + 1 < value.length) {
          const decimal = value.slice(index + 1, index + 4);
          if (/^[0-9]{3}$/u.test(decimal)) {
            token += String.fromCharCode(Number.parseInt(decimal, 10));
            index += 4;
            continue;
          }
          token += value[index + 1] ?? "";
          index += 2;
          continue;
        }
        token += value[index] ?? "";
        index += 1;
      }
      if (value[index] === '"') index += 1;
      tokens.push(token);
      continue;
    }
    const start = index;
    while (index < value.length && !/\s/u.test(value[index] ?? "")) index += 1;
    tokens.push(decodeDnsPresentation(value.slice(start, index)));
  }
  return tokens;
}

function parseZoneOwner(owner: string): { key: string; name: string } | null {
  const decoded = decodeDnsPresentation(owner).replace(/\.$/u, "");
  const withoutLocalDomain = decoded.toLowerCase().endsWith(".local")
    ? decoded.slice(0, -".local".length)
    : decoded;
  const suffix = `.${DIRECT_BONJOUR_SERVICE_TYPE}`;
  if (!withoutLocalDomain.toLowerCase().endsWith(suffix)) return null;
  return {
    key: withoutLocalDomain.toLowerCase(),
    name: withoutLocalDomain.slice(0, -suffix.length),
  };
}

/** Parses the zone-file output of macOS `dns-sd -Z`. */
export function parseMacBonjourZone(output: string): ReadonlyArray<MacBonjourInstance> {
  const records = new Map<
    string,
    { name: string; host?: string; port?: number; txt: Readonly<Record<string, string>> }
  >();
  for (const rawLine of output.split(/\r?\n/u)) {
    const line = rawLine.trim();
    const srv = /^(\S+)\s+SRV\s+\d+\s+\d+\s+(\d+)\s+(\S+)(?:\s*;.*)?$/u.exec(line);
    if (srv !== null) {
      const owner = srv[1]!;
      const parsedOwner = parseZoneOwner(owner);
      if (parsedOwner === null) continue;
      const port = Number.parseInt(srv[2]!, 10);
      if (!Number.isInteger(port) || port < 1 || port > 65_535) continue;
      const host = decodeDnsPresentation(srv[3]!).replace(/\.$/u, "");
      const previous = records.get(parsedOwner.key);
      records.set(parsedOwner.key, {
        name: previous?.name ?? parsedOwner.name,
        host,
        port,
        txt: previous?.txt ?? {},
      });
      continue;
    }
    const txt = /^(\S+)\s+TXT\s+(.+)$/u.exec(line);
    if (txt === null) continue;
    const owner = txt[1]!;
    const parsedOwner = parseZoneOwner(owner);
    if (parsedOwner === null) continue;
    const values: Record<string, string> = {};
    for (const token of parseTxtTokens(txt[2]!)) {
      const separator = token.indexOf("=");
      if (separator <= 0) continue;
      values[token.slice(0, separator)] = token.slice(separator + 1);
    }
    const previous = records.get(parsedOwner.key);
    records.set(parsedOwner.key, {
      name: previous?.name ?? parsedOwner.name,
      ...(previous?.host === undefined ? {} : { host: previous.host }),
      ...(previous?.port === undefined ? {} : { port: previous.port }),
      txt: values,
    });
  }
  return [...records.values()].flatMap((record) =>
    record.host === undefined || record.port === undefined
      ? []
      : [
          {
            name: record.name,
            host: record.host,
            port: record.port,
            txt: record.txt,
          },
        ],
  );
}

/** Parses `dns-sd -G v4v6`, retaining the interface index needed to classify the link. */
export function parseMacAddressLookup(output: string): ReadonlyArray<MacAddressRecord> {
  const records: Array<MacAddressRecord> = [];
  for (const rawLine of output.split(/\r?\n/u)) {
    const match =
      /^\s*\S+\s+(?:Add|Remove|Rmv)\s+\S+\s+(-?\d+)\s+(\S+)\s+(\S+)\s+\d+(?:\s+.*)?$/u.exec(
        rawLine,
      );
    if (match === null || /\bNo Such Record\b/u.test(rawLine)) continue;
    records.push({
      interfaceIndex: Number.parseInt(match[1]!, 10),
      host: match[2]!.replace(/\.$/u, "").toLowerCase(),
      address: match[3]!.replace(/%[^%]+$/u, ""),
    });
  }
  return records;
}

/** Parses the verbose macOS interface list used to distinguish Wi-Fi, USB and AWDL links. */
export function parseMacNetworkInterfaces(output: string): ReadonlyArray<MacNetworkInterface> {
  const interfaces: Array<MacNetworkInterface> = [];
  let current: MacNetworkInterface | undefined;
  for (const rawLine of output.split(/\r?\n/u)) {
    const header = /^([^\s:]+):\s+flags=\S*<([^>]*)>.*\bindex\s+(\d+)/u.exec(rawLine);
    if (header !== null) {
      current = {
        name: header[1]!,
        index: Number.parseInt(header[3]!, 10),
        type: "",
        flags: header[2]!,
        agentTypes: [],
      };
      interfaces.push(current);
      continue;
    }
    if (current === undefined) continue;
    const type = /^\s*type:\s*(.+?)\s*$/u.exec(rawLine);
    if (type !== null) {
      current = { ...current, type: type[1]! };
      interfaces[interfaces.length - 1] = current;
      continue;
    }
    if (/^\s*agent\b/u.test(rawLine)) {
      const agentTypes = [...rawLine.matchAll(/\btype:([^\s]+)/gu)].map((match) => match[1]!);
      current = {
        ...current,
        agentTypes: [...current.agentTypes, ...agentTypes],
      };
      interfaces[interfaces.length - 1] = current;
    }
  }
  return interfaces;
}

export function transportForNetworkInterface(
  networkInterface: Pick<MacNetworkInterface, "name" | "type" | "flags" | "agentTypes">,
): DirectDiscoveryTransport | null {
  if (isVirtualNetworkInterface(networkInterface.name)) return null;
  const kind = [networkInterface.type, ...networkInterface.agentTypes].join(" ");
  if (/^awdl\d*$/iu.test(networkInterface.name) || /\bAWDL\b/iu.test(kind)) {
    return "awdl";
  }
  if (/\bUSB\s+Ethernet\b|\bThunderbolt\b|\bUSB\b/iu.test(kind)) return "usb";
  if (/\bWi-?Fi\b|\bEthernet\b|\bWLAN\b/iu.test(kind)) return "lan";
  if (!networkInterface.flags.includes("UP")) return null;
  return null;
}

export function isVirtualNetworkInterface(name: string): boolean {
  const normalized = name.toLowerCase();
  if (/^awdl\d*$/u.test(normalized)) return false;
  return /^(lo|gif|stf|bridge|vmenet|utun|llw|nan|ap|anpi|feth|vmnet|vboxnet|tun|tap|wg|tailscale)\d*/u.test(
    normalized,
  );
}

function isLoopbackOrUnspecified(address: string): boolean {
  const normalized = address.toLowerCase();
  return (
    /^127\./u.test(normalized) ||
    normalized === "0.0.0.0" ||
    normalized === "::" ||
    normalized === "::1" ||
    normalized.startsWith("ff")
  );
}

function isPrivateIpv4(address: string): boolean {
  if (!NodeNet.isIPv4(address)) return false;
  const [a, b] = address.split(".").map((part) => Number.parseInt(part, 10));
  return (
    a === 10 || (a === 172 && b !== undefined && b >= 16 && b <= 31) || (a === 192 && b === 168)
  );
}

function isIpv6LinkLocal(address: string): boolean {
  const normalized = address.toLowerCase();
  if (normalized.startsWith("fe8") || normalized.startsWith("fe9")) return true;
  if (normalized.startsWith("fea") || normalized.startsWith("feb")) return true;
  return false;
}

const ADVERTISED_HOSTNAME_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/u;

function advertisedHostname(instance: MacBonjourInstance): string {
  const fromTxt = instance.txt.host?.trim().replace(/\.$/u, "");
  if (
    fromTxt !== undefined &&
    ADVERTISED_HOSTNAME_PATTERN.test(fromTxt) &&
    !fromTxt.includes("..") &&
    fromTxt.toLowerCase() !== "localhost" &&
    !fromTxt.toLowerCase().endsWith(".localhost") &&
    !isLoopbackOrUnspecified(fromTxt)
  ) {
    return fromTxt;
  }
  return instance.host.replace(/\.$/u, "");
}

interface DiscoveryAddressCandidate {
  readonly address: string;
  readonly interfaceName: string;
}

function pickDiscoveryAddress(
  addresses: ReadonlyArray<DiscoveryAddressCandidate>,
): DiscoveryAddressCandidate | undefined {
  return [...addresses].sort(
    (left, right) =>
      left.interfaceName.localeCompare(right.interfaceName) ||
      left.address.localeCompare(right.address),
  )[0];
}

/**
 * Combines one Bonjour source with each link where mDNS returned an address.
 * Every route keeps the advertised `.local` hostname for its URL, Host header
 * and TLS SNI; `connectAddress` is only the address actually dialed. AWDL
 * requires a link-local IPv6 address on an `awdl*` interface and fails closed.
 */
export function buildDirectDiscoveryServices(input: {
  readonly instances: ReadonlyArray<MacBonjourInstance>;
  readonly addresses: ReadonlyArray<MacAddressRecord>;
  readonly interfaces: ReadonlyArray<MacNetworkInterface>;
}): ReadonlyArray<DirectDiscoveryService> {
  const byIndex = new Map(input.interfaces.map((item) => [item.index, item]));
  const addressesByHost = new Map<string, Array<MacAddressRecord>>();
  for (const address of input.addresses) {
    const host = address.host.toLowerCase();
    const group = addressesByHost.get(host) ?? [];
    group.push(address);
    addressesByHost.set(host, group);
  }

  const services: Array<DirectDiscoveryService> = [];
  for (const instance of input.instances) {
    const hostKey = instance.host.toLowerCase();
    const candidates = new Map<
      DirectDiscoveryTransport,
      {
        ipv4: Array<DiscoveryAddressCandidate>;
        ipv6: Array<DiscoveryAddressCandidate>;
        linkLocalIpv6: Array<DiscoveryAddressCandidate>;
      }
    >();
    for (const record of addressesByHost.get(hostKey) ?? []) {
      if (isLoopbackOrUnspecified(record.address)) continue;
      const known = byIndex.get(record.interfaceIndex);
      // Without interface metadata the link cannot be trusted; guessing from the
      // address range would pick up containers and virtual networks as nearby Macs.
      if (known === undefined) continue;
      const transport = transportForNetworkInterface(known);
      if (transport === null) continue;
      if (transport === "awdl" && !/^awdl\d*$/iu.test(known.name)) continue;
      const entry = candidates.get(transport) ?? {
        ipv4: [],
        ipv6: [],
        linkLocalIpv6: [],
      };
      const address = { address: record.address, interfaceName: known.name };
      if (NodeNet.isIPv4(record.address)) {
        const usable =
          transport === "usb"
            ? !isLoopbackOrUnspecified(record.address)
            : isPrivateIpv4(record.address);
        if (usable) entry.ipv4.push(address);
      } else if (NodeNet.isIPv6(record.address)) {
        if (isIpv6LinkLocal(record.address)) {
          if (transport === "awdl") entry.linkLocalIpv6.push(address);
        } else if (transport !== "awdl") {
          entry.ipv6.push(address);
        }
      }
      candidates.set(transport, entry);
    }
    const hostname = advertisedHostname(instance);
    for (const transport of ["lan", "usb", "awdl"] as const) {
      const candidate = candidates.get(transport);
      if (candidate === undefined) continue;
      const selected =
        transport === "awdl"
          ? pickDiscoveryAddress(candidate.linkLocalIpv6)
          : (pickDiscoveryAddress(candidate.ipv4) ?? pickDiscoveryAddress(candidate.ipv6));
      if (selected === undefined) continue;
      const connectAddress =
        transport === "awdl" ? `${selected.address}%${selected.interfaceName}` : selected.address;
      services.push({
        name: instance.name,
        serviceType: DIRECT_BONJOUR_SERVICE_TYPE,
        serviceDomain: "local.",
        serviceInterface: selected.interfaceName,
        connectAddress,
        host: hostname,
        port: instance.port,
        txt: instance.txt,
        transport,
      });
    }
  }
  return services;
}

export function macBonjourZoneArguments(): ReadonlyArray<string> {
  return ["-includep2p", "-includeAWDL", "-t", "2", "-Z", DIRECT_BONJOUR_SERVICE_TYPE, "local."];
}

export function macBonjourLookupArguments(host: string): ReadonlyArray<string> {
  return ["-includep2p", "-includeAWDL", "-t", "2", "-G", "v4v6", `${host.replace(/\.$/u, "")}.`];
}

export function runMacCommand(
  executable: string,
  args: ReadonlyArray<string>,
  timeoutMs: number,
  spawnProcess: typeof NodeChildProcess.spawn = NodeChildProcess.spawn,
): Promise<MacCommandResult> {
  return new Promise((resolve, reject) => {
    const child = spawnProcess(executable, [...args], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let settled = false;
    const finish = (result: MacCommandResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimeout);
      clearTimeout(forceKill);
      resolve(result);
    };
    const kill = (signal: NodeJS.Signals) => {
      if (child.exitCode === null && child.signalCode === null) child.kill(signal);
    };
    const forceKill = setTimeout(() => kill("SIGKILL"), timeoutMs + 500);
    forceKill.unref?.();
    const hardTimeout = setTimeout(() => {
      kill("SIGTERM");
    }, timeoutMs);
    hardTimeout.unref?.();
    child.stdout?.on("data", (chunk: Buffer | string) => {
      if (stdout.length < MAX_CAPTURE_BYTES) {
        stdout += chunk.toString().slice(0, MAX_CAPTURE_BYTES - stdout.length);
      }
    });
    child.stderr?.on("data", (chunk: Buffer | string) => {
      if (stderr.length < MAX_CAPTURE_BYTES) {
        stderr += chunk.toString().slice(0, MAX_CAPTURE_BYTES - stderr.length);
      }
    });
    child.once("error", (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimeout);
      clearTimeout(forceKill);
      reject(error);
    });
    child.once("close", (exitCode) => {
      finish({ stdout, stderr, exitCode });
    });
  });
}

export async function scanDirectEnvironments(input?: {
  readonly platform?: NodeJS.Platform;
  readonly spawnProcess?: typeof NodeChildProcess.spawn;
}): Promise<ReadonlyArray<DirectDiscoveryService>> {
  // oxlint-disable-next-line t3code/no-global-process-runtime -- Standalone scanner defaults to the host platform outside any Effect runtime.
  if ((input?.platform ?? process.platform) !== "darwin") return [];
  const spawnProcess = input?.spawnProcess ?? NodeChildProcess.spawn;
  const [zoneResult, interfacesResult] = await Promise.all([
    runMacCommand("/usr/bin/dns-sd", macBonjourZoneArguments(), 3_500, spawnProcess).catch(
      () => undefined,
    ),
    runMacCommand("/sbin/ifconfig", ["-v"], 2_000, spawnProcess).catch(() => undefined),
  ]);
  if (zoneResult === undefined) return [];
  const instances = parseMacBonjourZone(zoneResult.stdout);
  if (instances.length === 0) return [];
  const interfaces =
    interfacesResult === undefined ? [] : parseMacNetworkInterfaces(interfacesResult.stdout);
  const uniqueHosts = [...new Set(instances.map((instance) => instance.host.toLowerCase()))];
  const lookups = await Promise.all(
    uniqueHosts.map((host) =>
      runMacCommand("/usr/bin/dns-sd", macBonjourLookupArguments(host), 3_500, spawnProcess)
        .then((result) => parseMacAddressLookup(result.stdout))
        .catch(() => [] as ReadonlyArray<MacAddressRecord>),
    ),
  );
  return buildDirectDiscoveryServices({
    instances,
    addresses: lookups.flat(),
    interfaces,
  });
}
