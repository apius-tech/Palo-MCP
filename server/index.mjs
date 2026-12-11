#!/usr/bin/env node

// dist/index.js
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

// dist/config/firewalls.js
import { z } from "zod";
import { readFileSync, writeFileSync, mkdirSync } from "fs";
import { join, dirname } from "path";
import { homedir } from "os";

// dist/config/keychain.js
var SERVICE = "panos-mcp";
var EntryClass;
var keychainAvailable = false;
async function ensureLoaded() {
  if (EntryClass !== void 0)
    return;
  try {
    const mod = await import("@napi-rs/keyring");
    EntryClass = mod.Entry;
    keychainAvailable = true;
  } catch {
    EntryClass = null;
    keychainAvailable = false;
    process.stderr.write("[panos-mcp] WARNING: Keychain unavailable \u2014 API keys will be stored in plaintext\n");
    return;
  }
  try {
    new EntryClass(SERVICE, "__availability_test__").getPassword();
  } catch (err) {
    process.stderr.write(`[panos-mcp] WARNING: Keychain probe failed \u2014 ${describe(err)}
`);
  }
}
function describe(err) {
  return err instanceof Error ? err.message : String(err);
}
async function initKeychain() {
  await ensureLoaded();
}
function isKeychainAvailable() {
  return keychainAvailable;
}
async function getKey(name) {
  await ensureLoaded();
  if (!keychainAvailable || !EntryClass)
    return null;
  try {
    return new EntryClass(SERVICE, name).getPassword() ?? null;
  } catch (err) {
    process.stderr.write(`[panos-mcp] WARNING: Keychain read failed for "${name}" \u2014 ${describe(err)}
`);
    return null;
  }
}
async function setKey(name, key) {
  await ensureLoaded();
  if (!EntryClass)
    return;
  new EntryClass(SERVICE, name).setPassword(key);
}

// dist/config/firewalls.js
var firewallFileEntrySchema = z.object({
  name: z.string().min(1).max(63),
  host: z.string().min(1),
  api_key: z.string().optional(),
  verify_ssl: z.boolean().optional()
});
var firewallConfigSchema = z.object({
  firewalls: z.array(firewallFileEntrySchema).min(1)
});
function sanitizeHost(host) {
  return host.replace(/^https?:\/\//, "").replace(/\/+$/, "").trim();
}
var entries = [];
var keyMap = /* @__PURE__ */ new Map();
var defaultConfigPath = join(homedir(), ".config", "panos-mcp", "firewalls.json");
function getConfigPath() {
  return process.env.PANOS_FIREWALLS_CONFIG ?? defaultConfigPath;
}
async function loadFirewallConfig() {
  entries = [];
  keyMap.clear();
  await initKeychain();
  const configPath = getConfigPath();
  let raw;
  try {
    raw = readFileSync(configPath, "utf-8");
  } catch {
    return;
  }
  const parsed = firewallConfigSchema.parse(JSON.parse(raw));
  const fileEntries = parsed.firewalls.map((e) => ({
    name: e.name,
    host: sanitizeHost(e.host),
    api_key: e.api_key,
    verify_ssl: e.verify_ssl ?? false
  }));
  if (isKeychainAvailable()) {
    const toMigrate = fileEntries.filter((e) => e.api_key);
    if (toMigrate.length > 0) {
      try {
        for (const e of toMigrate) {
          await setKey(e.name, e.api_key);
        }
        const cleaned = { firewalls: fileEntries.map(({ name, host }) => ({ name, host })) };
        writeFileSync(configPath, JSON.stringify(cleaned, null, 2) + "\n");
        process.stderr.write(`[panos-mcp] Migrated ${toMigrate.length} API key(s) to system keychain
`);
      } catch (err) {
        process.stderr.write(`[panos-mcp] ERROR: Migration failed \u2014 ${String(err)}. Keys remain in plaintext.
`);
      }
    }
  }
  entries = fileEntries.map(({ name, host, verify_ssl }) => ({ name, host, verify_ssl }));
  for (const e of entries) {
    if (isKeychainAvailable()) {
      const fileEntry = fileEntries.find((f) => f.name === e.name);
      const key = await getKey(e.name) ?? fileEntry?.api_key ?? null;
      if (key) {
        keyMap.set(e.name, key);
      } else {
        process.stderr.write(`[panos-mcp] WARNING: No keychain entry for firewall "${e.name}" \u2014 it will be unavailable
`);
      }
    } else {
      const fileEntry = fileEntries.find((f) => f.name === e.name);
      if (fileEntry?.api_key)
        keyMap.set(e.name, fileEntry.api_key);
    }
  }
}
function resolveFirewall(name) {
  if (name) {
    const e = entries.find((e2) => e2.name === name);
    if (!e)
      return null;
    const key = keyMap.get(e.name);
    if (!key)
      return null;
    return { ...e, api_key: key };
  }
  if (entries.length === 1) {
    const e = entries[0];
    const key = keyMap.get(e.name);
    if (!key)
      return null;
    return { ...e, api_key: key };
  }
  if (entries.length > 1)
    return null;
  const host = sanitizeHost(process.env.PANOS_HOST ?? "");
  const api_key = (process.env.PANOS_API_KEY ?? "").trim();
  if (host && api_key)
    return { name: "env", host, api_key, verify_ssl: false };
  return null;
}
function isMultiFirewall() {
  return entries.length > 1;
}
function getFirewallEntries() {
  return entries;
}

// dist/api/proxy.js
import { Agent, ProxyAgent } from "undici";
import { connect as tlsConnect } from "tls";
import { SocksClient } from "socks";
var SCHEME_DEFAULT_PORT = {
  http: 80,
  https: 443,
  socks5: 1080,
  socks5h: 1080,
  socks4: 1080,
  socks4a: 1080
};
function parseProxyUrl(raw, source, forced) {
  if (!raw)
    return null;
  const normalized = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `http://${raw}`;
  let url;
  try {
    url = new URL(normalized);
  } catch {
    return null;
  }
  const scheme = url.protocol.replace(/:$/, "").toLowerCase();
  if (!(scheme in SCHEME_DEFAULT_PORT))
    return null;
  const host = url.hostname;
  if (!host)
    return null;
  const port = url.port ? Number(url.port) : SCHEME_DEFAULT_PORT[scheme];
  if (!Number.isFinite(port) || port <= 0 || port > 65535)
    return null;
  return {
    scheme,
    host,
    port,
    username: url.username ? decodeURIComponent(url.username) : void 0,
    password: url.password ? decodeURIComponent(url.password) : void 0,
    source,
    forced
  };
}
function resolveProxyFromEnv(env = process.env) {
  const candidates = [
    { name: "PANOS_PROXY", forced: true },
    { name: "HTTPS_PROXY", forced: false },
    { name: "https_proxy", forced: false },
    { name: "HTTP_PROXY", forced: false },
    { name: "http_proxy", forced: false },
    { name: "ALL_PROXY", forced: false },
    { name: "all_proxy", forced: false }
  ];
  for (const { name, forced } of candidates) {
    const raw = env[name]?.trim();
    if (!raw)
      continue;
    const parsed = parseProxyUrl(raw, name, forced);
    if (parsed)
      return parsed;
  }
  return null;
}
function shouldBypassProxy(host, noProxyEnv) {
  if (!noProxyEnv)
    return false;
  const target = host.toLowerCase();
  for (const rawEntry of noProxyEnv.split(",")) {
    const entry = rawEntry.trim().toLowerCase();
    if (!entry)
      continue;
    if (entry === "*")
      return true;
    if (entry === target)
      return true;
    const suffix = entry.startsWith(".") ? entry : `.${entry}`;
    if (target.endsWith(suffix))
      return true;
  }
  return false;
}
function buildDispatcher(targetUrl, verifySSL = false, env = process.env) {
  const proxy = resolveProxyFromEnv(env);
  if (!proxy)
    return defaultAgent(verifySSL);
  let targetHost = "";
  try {
    targetHost = new URL(targetUrl).hostname;
  } catch {
  }
  if (!proxy.forced && targetHost && shouldBypassProxy(targetHost, env.NO_PROXY ?? env.no_proxy)) {
    return defaultAgent(verifySSL);
  }
  switch (proxy.scheme) {
    case "http":
    case "https":
      return buildHttpProxyAgent(proxy, verifySSL);
    case "socks5":
    case "socks5h":
    case "socks4":
    case "socks4a":
      return buildSocksAgent(proxy, verifySSL);
  }
}
function defaultAgent(verifySSL) {
  return new Agent({ connect: { rejectUnauthorized: verifySSL } });
}
function buildHttpProxyAgent(proxy, verifySSL) {
  const { scheme, host, port, username: username2, password: password2 } = proxy;
  const auth = username2 ? `${encodeURIComponent(username2)}:${encodeURIComponent(password2 ?? "")}@` : "";
  const uri = `${scheme}://${auth}${host}:${port}`;
  return new ProxyAgent({
    uri,
    requestTls: { rejectUnauthorized: verifySSL },
    proxyTls: { rejectUnauthorized: false }
  });
}
function buildSocksAgent(proxy, verifySSL) {
  const socksType = proxy.scheme.startsWith("socks5") ? 5 : 4;
  return new Agent({
    connect: async (opts, callback) => {
      try {
        const hostname = opts.hostname ?? opts.host;
        const port = Number(opts.port) || (opts.protocol === "https:" ? 443 : 80);
        const { socket } = await SocksClient.createConnection({
          proxy: {
            host: proxy.host,
            port: proxy.port,
            type: socksType,
            userId: proxy.username,
            password: proxy.password
          },
          command: "connect",
          destination: { host: hostname, port }
        });
        if (opts.protocol === "https:") {
          const tlsSock = tlsConnect({
            socket,
            servername: opts.servername || hostname,
            rejectUnauthorized: verifySSL,
            ALPNProtocols: ["http/1.1"]
          });
          tlsSock.once("secureConnect", () => callback(null, tlsSock));
          tlsSock.once("error", (err) => callback(err, null));
        } else {
          callback(null, socket);
        }
      } catch (err) {
        callback(err, null);
      }
    }
  });
}
function describeProxy(env = process.env) {
  const proxy = resolveProxyFromEnv(env);
  if (!proxy)
    return null;
  const creds = proxy.username ? `${proxy.username}:***@` : "";
  return `${proxy.scheme}://${creds}${proxy.host}:${proxy.port} (from ${proxy.source})`;
}

// dist/tools/firewalls.js
function registerFirewallTools(server2) {
  server2.tool("list_firewalls", "[READ-ONLY] Lists all configured firewall targets. Shows names and hosts (never API keys). Indicates whether the 'firewall' parameter is required for other tools.", {}, { title: "List Firewalls", readOnlyHint: true, destructiveHint: false }, async () => {
    const entries2 = getFirewallEntries();
    const multi = isMultiFirewall();
    let mode;
    if (entries2.length === 0) {
      mode = "environment";
    } else if (entries2.length === 1) {
      mode = "single";
    } else {
      mode = "multi";
    }
    const firewalls = entries2.map((e) => ({ name: e.name, host: e.host }));
    const data = {
      mode,
      firewall_param_required: multi,
      firewalls
    };
    if (entries2.length === 0) {
      const host = process.env.PANOS_HOST;
      if (host) {
        data.firewalls = [{ name: "env", host }];
      }
    }
    return {
      content: [{ type: "text", text: JSON.stringify(data, null, 2) }]
    };
  });
}

// dist/api/client.js
import { XMLParser } from "fast-xml-parser";
import { fetch } from "undici";
var xmlParser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_"
});
function resolveTarget(firewallParam) {
  if (isMultiFirewall() && !firewallParam) {
    return {
      success: false,
      error: "Multiple firewalls configured. The 'firewall' parameter is required \u2014 use list_firewalls to see available names."
    };
  }
  const entry = resolveFirewall(firewallParam);
  if (!entry) {
    if (firewallParam) {
      return {
        success: false,
        error: `Firewall '${firewallParam}' not found. Use list_firewalls to see available names.`
      };
    }
    return {
      success: false,
      error: "No firewall configured. Set PANOS_HOST/PANOS_API_KEY environment variables or provide a firewalls.json config file."
    };
  }
  return { host: entry.host, apiKey: entry.api_key, verifySSL: entry.verify_ssl };
}
function isApiError(result) {
  return "success" in result && !result.host;
}
function connectError(error) {
  const msg = error instanceof Error ? error.message : String(error);
  const cause = error instanceof Error && error.cause;
  const causeStr = cause instanceof Error ? cause.message : cause ? String(cause) : null;
  const proxy = describeProxy();
  const proxyStr = proxy ? ` [via ${proxy}]` : "";
  return `Error connecting to firewall: ${msg}${causeStr ? ` (${causeStr})` : ""}${proxyStr}`;
}
async function makeRequest(url, apiKey = "", verifySSL = false) {
  const dispatcher = buildDispatcher(url, verifySSL);
  const headers = {};
  if (apiKey)
    headers["X-PAN-KEY"] = apiKey;
  const response = await fetch(url, {
    method: "GET",
    headers,
    dispatcher
  });
  if (!response.ok) {
    return {
      success: false,
      error: `HTTP ${response.status} ${response.statusText}`
    };
  }
  const xmlText = await response.text();
  let parsed;
  try {
    parsed = xmlParser.parse(xmlText);
  } catch (err) {
    return {
      success: false,
      error: `Failed to parse XML response: ${err instanceof Error ? err.message : String(err)}`
    };
  }
  if (parsed.response?.["@_status"] === "error") {
    return {
      success: false,
      error: `PanOS API Error: ${JSON.stringify(parsed.response.msg || parsed.response)}`
    };
  }
  return {
    success: true,
    data: parsed.response?.result ?? parsed.response?.msg ?? "OK"
  };
}
async function executeOpCommand(cmd, target) {
  if (!target) {
    const resolved = resolveTarget();
    if (isApiError(resolved))
      return resolved;
    target = resolved;
  }
  const url = `https://${target.host}/api/?type=op&cmd=${encodeURIComponent(cmd)}`;
  try {
    return await makeRequest(url, target.apiKey, target.verifySSL);
  } catch (error) {
    return {
      success: false,
      error: connectError(error)
    };
  }
}
async function executeLogQuery(logType, nlogs, query, target) {
  let url = `https://${target.host}/api/?type=log&log-type=${encodeURIComponent(logType)}&nlogs=${nlogs}`;
  if (query) {
    url += `&query=${encodeURIComponent(query)}`;
  }
  let submitResult;
  try {
    submitResult = await makeRequest(url, target.apiKey, target.verifySSL);
  } catch (error) {
    return {
      success: false,
      error: `Error submitting log query: ${error instanceof Error ? error.message : String(error)}`
    };
  }
  if (!submitResult.success)
    return submitResult;
  const jobId = submitResult.data?.job;
  if (!jobId) {
    return { success: false, error: "No job ID returned from log query" };
  }
  const pollUrl = `https://${target.host}/api/?type=log&action=get&job-id=${jobId}`;
  const maxAttempts = 30;
  const pollIntervalMs = 1e3;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
    let pollResult;
    try {
      pollResult = await makeRequest(pollUrl, target.apiKey, target.verifySSL);
    } catch (error) {
      return {
        success: false,
        error: `Error polling log results: ${error instanceof Error ? error.message : String(error)}`
      };
    }
    if (!pollResult.success)
      return pollResult;
    const status = pollResult.data?.job?.status || pollResult.data?.log?.logs?.["@_progress"];
    if (status === "FIN" || pollResult.data?.log?.logs?.["@_progress"] === "100") {
      return { success: true, data: pollResult.data?.log?.logs };
    }
  }
  return { success: false, error: `Log query timed out after ${maxAttempts} seconds (job ${jobId})` };
}
async function getConfig(xpath, target) {
  if (!target) {
    const resolved = resolveTarget();
    if (isApiError(resolved))
      return resolved;
    target = resolved;
  }
  const url = `https://${target.host}/api/?type=config&action=get&xpath=${encodeURIComponent(xpath)}`;
  try {
    return await makeRequest(url, target.apiKey, target.verifySSL);
  } catch (error) {
    return {
      success: false,
      error: connectError(error)
    };
  }
}
async function setConfig(xpath, element, target) {
  if (!target) {
    const resolved = resolveTarget();
    if (isApiError(resolved))
      return resolved;
    target = resolved;
  }
  const url = `https://${target.host}/api/?type=config&action=set&xpath=${encodeURIComponent(xpath)}&element=${encodeURIComponent(element)}`;
  try {
    return await makeRequest(url, target.apiKey, target.verifySSL);
  } catch (error) {
    return {
      success: false,
      error: connectError(error)
    };
  }
}
async function deleteConfig(xpath, target) {
  if (!target) {
    const resolved = resolveTarget();
    if (isApiError(resolved))
      return resolved;
    target = resolved;
  }
  const url = `https://${target.host}/api/?type=config&action=delete&xpath=${encodeURIComponent(xpath)}`;
  try {
    return await makeRequest(url, target.apiKey, target.verifySSL);
  } catch (error) {
    return {
      success: false,
      error: connectError(error)
    };
  }
}
async function moveConfig(xpath, where, dst, target) {
  if (!target) {
    const resolved = resolveTarget();
    if (isApiError(resolved))
      return resolved;
    target = resolved;
  }
  let url = `https://${target.host}/api/?type=config&action=move&xpath=${encodeURIComponent(xpath)}&where=${encodeURIComponent(where)}`;
  if (dst) {
    url += `&dst=${encodeURIComponent(dst)}`;
  }
  try {
    return await makeRequest(url, target.apiKey, target.verifySSL);
  } catch (error) {
    return {
      success: false,
      error: connectError(error)
    };
  }
}
async function commitConfig(cmd, target) {
  if (!target) {
    const resolved = resolveTarget();
    if (isApiError(resolved))
      return resolved;
    target = resolved;
  }
  const url = `https://${target.host}/api/?type=commit&cmd=${encodeURIComponent(cmd)}`;
  try {
    return await makeRequest(url, target.apiKey, target.verifySSL);
  } catch (error) {
    return {
      success: false,
      error: connectError(error)
    };
  }
}
async function commitAll(cmd, target) {
  if (!target) {
    const resolved = resolveTarget();
    if (isApiError(resolved))
      return resolved;
    target = resolved;
  }
  const url = `https://${target.host}/api/?type=commit&action=all&cmd=${encodeURIComponent(cmd)}`;
  try {
    return await makeRequest(url, target.apiKey, target.verifySSL);
  } catch (error) {
    return {
      success: false,
      error: connectError(error)
    };
  }
}
function formatResponse(result) {
  if (!result.success) {
    return {
      content: [{ type: "text", text: `Error: ${result.error}` }]
    };
  }
  return {
    content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }]
  };
}

// dist/schemas/panos.js
import { z as z2 } from "zod";
function xmlEscape(value) {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");
}
var configXpath = z2.string().startsWith("/config").describe("XPath to a configuration location (must start with '/config')");
var deviceGroup = z2.string().min(1).describe("Name of the device group");
var nlogsSchema = z2.number().int().min(1).max(5e3).optional().describe("Number of logs to retrieve (default: 20, max: 5000)");
var xmlElement = z2.string().min(1).startsWith("<").describe("XML element string (must start with '<')");
var xmlCommand = z2.string().min(1).startsWith("<").describe("XML operational command (must start with '<')");
var commitDescription = z2.string().max(512).optional().describe("Optional commit description/comment");
var partialAdmin = z2.string().min(1).max(63).optional().describe("Commit only changes made by this admin user");
var logQuery = z2.string().max(2048).optional().describe("Filter query for log retrieval");
var firewallName = z2.string().min(1).max(63).optional().describe("Target firewall name (from firewalls.json). Required when multiple firewalls are configured; optional otherwise.");
var firewallHost = z2.string().min(1).describe("Firewall hostname or IP address");
var username = z2.string().min(1).describe("PanOS admin username");
var password = z2.string().min(1).describe("PanOS admin password");
var saveName = z2.string().min(1).max(63).optional().describe("If provided, save the firewall entry to firewalls.json under this name");

// dist/tools/system.js
function registerSystemTools(server2) {
  server2.tool("get_firewall_info", "[READ-ONLY] Retrieves system information (hostname, model, serial, software version) from the PanOS firewall. Executes: show system info.", {
    firewall: firewallName
  }, { title: "Get Firewall Info", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><system><info></info></system></show>", target);
    if (result.success && result.data?.system) {
      result.data = result.data.system;
    }
    return formatResponse(result);
  });
  server2.tool("get_ha_status", "[READ-ONLY] Retrieves high-availability (HA) state and peer information from the firewall. Executes: show high-availability state.", {
    firewall: firewallName
  }, { title: "Get HA Status", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><high-availability><state></state></high-availability></show>", target);
    return formatResponse(result);
  });
  server2.tool("get_active_sessions", "[READ-ONLY] Retrieves active session count and summary from the firewall. Executes: show session info.", {
    firewall: firewallName
  }, { title: "Get Active Sessions", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><session><info></info></session></show>", target);
    return formatResponse(result);
  });
  server2.tool("get_system_resources", "[READ-ONLY] Retrieves system resource utilization including CPU, memory, and disk usage. Executes: show system resources.", {
    firewall: firewallName
  }, { title: "Get System Resources", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><system><resources></resources></system></show>", target);
    return formatResponse(result);
  });
}

// dist/tools/network.js
import { z as z3 } from "zod";
function registerNetworkTools(server2) {
  server2.tool("get_interfaces", "[READ-ONLY] Retrieves all network interfaces with their status, IP addresses, and configuration. Executes: show interface all.", {
    firewall: firewallName
  }, { title: "Get Interfaces", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><interface>all</interface></show>", target);
    return formatResponse(result);
  });
  server2.tool("get_zones", "[READ-ONLY] Retrieves all security zones configured on the firewall. Reads config at: /config/.../vsys/entry/zone.", {
    firewall: firewallName
  }, { title: "Get Zones", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/zone", target);
    return formatResponse(result);
  });
  server2.tool("get_routing_table", "[READ-ONLY] Retrieves the current routing table from the firewall. Executes: show routing route.", {
    firewall: firewallName
  }, { title: "Get Routing Table", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><routing><route></route></routing></show>", target);
    return formatResponse(result);
  });
  server2.tool("get_arp_table", "[READ-ONLY] Retrieves ARP table entries from the firewall. Executes: show arp entry all.", {
    firewall: firewallName
  }, { title: "Get ARP Table", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><arp><entry>all</entry></arp></show>", target);
    return formatResponse(result);
  });
  server2.tool("get_vlans", "[READ-ONLY] Retrieves VLAN configuration from the firewall. Reads config at: /config/.../network/vlan.", {
    firewall: firewallName
  }, { title: "Get VLANS", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/network/vlan", target);
    return formatResponse(result);
  });
  server2.tool("get_dhcp_leases", "[READ-ONLY] Retrieves DHCP server lease information. Executes: show dhcp server lease all.", {
    firewall: firewallName
  }, { title: "Get DHCP Leases", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><dhcp><server><lease>all</lease></server></dhcp></show>", target);
    return formatResponse(result);
  });
  server2.tool("get_dns_proxy", "[READ-ONLY] Retrieves DNS proxy configuration. Reads config at: /config/.../network/dns-proxy.", {
    firewall: firewallName
  }, { title: "Get DNS Proxy", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/network/dns-proxy", target);
    return formatResponse(result);
  });
  server2.tool("get_static_routes", "[READ-ONLY] Retrieves static routes from a virtual router. Reads config at: /config/.../virtual-router/entry/routing-table/ip/static-route.", {
    virtual_router: z3.string().min(1).max(63).optional().describe("Virtual router name (default: 'default')"),
    firewall: firewallName
  }, { title: "Get Static Routes", readOnlyHint: true, destructiveHint: false }, async ({ virtual_router, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const vr = virtual_router || "default";
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/network/virtual-router/entry[@name='${vr}']/routing-table/ip/static-route`;
    const result = await getConfig(xpath, target);
    return formatResponse(result);
  });
  server2.tool("add_static_route", "[MODIFIES CONFIG] Creates a static route in a virtual router. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z3.string().min(1).max(63).describe("Static route name"),
    destination: z3.string().min(1).describe("Destination CIDR (e.g. '10.0.0.0/8', '0.0.0.0/0')"),
    nexthop_type: z3.enum(["ip-address", "next-vr", "none"]).describe("Next-hop type"),
    nexthop_value: z3.string().optional().describe("Next-hop IP address or virtual router name (required for ip-address and next-vr types)"),
    interface: z3.string().optional().describe("Egress interface (e.g. 'ethernet1/1')"),
    metric: z3.number().int().min(1).max(65535).optional().describe("Route metric (default: 10)"),
    virtual_router: z3.string().min(1).max(63).optional().describe("Virtual router name (default: 'default')"),
    firewall: firewallName
  }, { title: "Add Static Route", readOnlyHint: false, destructiveHint: true }, async ({ name, destination, nexthop_type, nexthop_value, interface: iface, metric, virtual_router, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const vr = virtual_router || "default";
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/network/virtual-router/entry[@name='${vr}']/routing-table/ip/static-route`;
    let element = `<entry name="${xmlEscape(name)}">`;
    element += `<destination>${xmlEscape(destination)}</destination>`;
    if (nexthop_type === "ip-address" && nexthop_value) {
      element += `<nexthop><ip-address>${xmlEscape(nexthop_value)}</ip-address></nexthop>`;
    } else if (nexthop_type === "next-vr" && nexthop_value) {
      element += `<nexthop><next-vr>${xmlEscape(nexthop_value)}</next-vr></nexthop>`;
    } else if (nexthop_type === "none") {
      element += `<nexthop><none/></nexthop>`;
    }
    if (iface)
      element += `<interface>${xmlEscape(iface)}</interface>`;
    if (metric !== void 0)
      element += `<metric>${metric}</metric>`;
    element += `</entry>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
  server2.tool("delete_static_route", "[MODIFIES CONFIG] Deletes a static route from a virtual router. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z3.string().min(1).max(63).describe("Static route name to delete"),
    virtual_router: z3.string().min(1).max(63).optional().describe("Virtual router name (default: 'default')"),
    firewall: firewallName
  }, { title: "Delete Static Route", readOnlyHint: false, destructiveHint: true }, async ({ name, virtual_router, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const vr = virtual_router || "default";
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/network/virtual-router/entry[@name='${vr}']/routing-table/ip/static-route/entry[@name='${name}']`;
    const result = await deleteConfig(xpath, target);
    return formatResponse(result);
  });
}

// dist/tools/security.js
import { z as z4 } from "zod";
function members(items) {
  return items.map((i) => `<member>${xmlEscape(i)}</member>`).join("");
}
function registerSecurityTools(server2) {
  server2.tool("get_security_rules", "[READ-ONLY] Retrieves all security policy rules from the firewall. Reads config at: /config/.../rulebase/security/rules.", {
    firewall: firewallName
  }, { title: "Get Security Rules", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/security/rules", target);
    return formatResponse(result);
  });
  server2.tool("get_security_profiles", "[READ-ONLY] Retrieves security profiles including antivirus, vulnerability, spyware, and URL filtering profiles. Reads config at: /config/.../vsys/entry/profiles.", {
    firewall: firewallName
  }, { title: "Get Security Profiles", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/profiles", target);
    return formatResponse(result);
  });
  server2.tool("get_security_profile_groups", "[READ-ONLY] Retrieves security profile groups that combine multiple security profiles. Reads config at: /config/.../vsys/entry/profile-group.", {
    firewall: firewallName
  }, { title: "Get Security Profile Groups", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/profile-group", target);
    return formatResponse(result);
  });
  server2.tool("get_pbf_rules", "[READ-ONLY] Retrieves policy-based forwarding (PBF) rules. Reads config at: /config/.../rulebase/pbf/rules.", {
    firewall: firewallName
  }, { title: "Get PBF Rules", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/pbf/rules", target);
    return formatResponse(result);
  });
  server2.tool("get_dos_profiles", "[READ-ONLY] Retrieves DoS protection profiles. Reads config at: /config/.../profiles/dos-protection.", {
    firewall: firewallName
  }, { title: "Get Dos Profiles", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/profiles/dos-protection", target);
    return formatResponse(result);
  });
  server2.tool("get_qos_rules", "[READ-ONLY] Retrieves QoS policy rules. Reads config at: /config/.../rulebase/qos/rules.", {
    firewall: firewallName
  }, { title: "Get QoS Rules", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/qos/rules", target);
    return formatResponse(result);
  });
  server2.tool("add_security_rule", "[MODIFIES CONFIG] Creates a new security policy rule. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z4.string().min(1).max(63).describe("Rule name"),
    from_zones: z4.array(z4.string().min(1)).min(1).describe("Source zones (e.g. ['trust', 'dmz'])"),
    to_zones: z4.array(z4.string().min(1)).min(1).describe("Destination zones (e.g. ['untrust'])"),
    source: z4.array(z4.string().min(1)).min(1).describe("Source addresses or 'any'"),
    source_user: z4.array(z4.string().min(1)).min(1).optional().describe("Source users or groups (e.g. ['example\\jdoe', 'cn=admins,ou=groups,dc=example,dc=com']) or 'any', 'known-user', 'unknown', 'pre-logon'. Omit for PanOS default (any)."),
    destination: z4.array(z4.string().min(1)).min(1).describe("Destination addresses or 'any'"),
    application: z4.array(z4.string().min(1)).min(1).describe("Applications (e.g. ['web-browsing', 'ssl']) or 'any'"),
    service: z4.array(z4.string().min(1)).min(1).describe("Services (e.g. ['application-default', 'service-http']) or 'any'"),
    action: z4.enum(["allow", "deny", "drop", "reset-client", "reset-server", "reset-both"]).describe("Rule action"),
    log_end: z4.boolean().optional().describe("Log at session end (default: true in PanOS)"),
    log_start: z4.boolean().optional().describe("Log at session start"),
    profile_group: z4.string().optional().describe("Security profile group name to apply"),
    description: z4.string().max(1023).optional().describe("Optional description"),
    disabled: z4.boolean().optional().describe("Create rule in disabled state"),
    tag: z4.array(z4.string().min(1)).optional().describe("Tags to apply to the rule"),
    firewall: firewallName
  }, { title: "Add Security Rule", readOnlyHint: false, destructiveHint: true }, async ({ name, from_zones, to_zones, source, source_user, destination, application, service, action, log_end, log_start, profile_group, description, disabled, tag, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/security/rules";
    let element = `<entry name="${xmlEscape(name)}">`;
    element += `<from>${members(from_zones)}</from>`;
    element += `<to>${members(to_zones)}</to>`;
    element += `<source>${members(source)}</source>`;
    if (source_user && source_user.length > 0)
      element += `<source-user>${members(source_user)}</source-user>`;
    element += `<destination>${members(destination)}</destination>`;
    element += `<application>${members(application)}</application>`;
    element += `<service>${members(service)}</service>`;
    element += `<action>${action}</action>`;
    if (log_end !== void 0)
      element += `<log-end>${log_end ? "yes" : "no"}</log-end>`;
    if (log_start !== void 0)
      element += `<log-start>${log_start ? "yes" : "no"}</log-start>`;
    if (profile_group)
      element += `<profile-setting><group><member>${xmlEscape(profile_group)}</member></group></profile-setting>`;
    if (description)
      element += `<description>${xmlEscape(description)}</description>`;
    if (disabled !== void 0)
      element += `<disabled>${disabled ? "yes" : "no"}</disabled>`;
    if (tag && tag.length > 0)
      element += `<tag>${members(tag)}</tag>`;
    element += `</entry>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
  server2.tool("move_security_rule", "[MODIFIES CONFIG] Moves a security policy rule to a new position in the rulebase. Rule order determines evaluation priority. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z4.string().min(1).max(63).describe("Name of the security rule to move"),
    where: z4.enum(["top", "bottom", "before", "after"]).describe("Position to move the rule to"),
    destination: z4.string().optional().describe("Reference rule name (required when 'where' is 'before' or 'after')"),
    firewall: firewallName
  }, { title: "Move Security Rule", readOnlyHint: false, destructiveHint: true }, async ({ name, where, destination, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    if ((where === "before" || where === "after") && !destination) {
      return formatResponse({ success: false, error: "'destination' is required when 'where' is 'before' or 'after'" });
    }
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/security/rules/entry[@name='${name}']`;
    const result = await moveConfig(xpath, where, destination, target);
    return formatResponse(result);
  });
  server2.tool("delete_security_rule", "[MODIFIES CONFIG] Deletes a security policy rule. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z4.string().min(1).max(63).describe("Rule name to delete"),
    firewall: firewallName
  }, { title: "Delete Security Rule", readOnlyHint: false, destructiveHint: true }, async ({ name, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/security/rules/entry[@name='${name}']`;
    const result = await deleteConfig(xpath, target);
    return formatResponse(result);
  });
  server2.tool("set_security_rule_disabled", "[MODIFIES CONFIG] Enables or disables a security policy rule. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z4.string().min(1).max(63).describe("Rule name"),
    disabled: z4.boolean().describe("true to disable the rule, false to enable it"),
    firewall: firewallName
  }, { title: "Set Security Rule Disabled", readOnlyHint: false, destructiveHint: true }, async ({ name, disabled, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/security/rules/entry[@name='${name}']`;
    const element = `<disabled>${disabled ? "yes" : "no"}</disabled>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
  server2.tool("add_pbf_rule", "[MODIFIES CONFIG] Creates a new policy-based forwarding (PBF) rule. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z4.string().min(1).max(63).describe("Rule name"),
    from_zones: z4.array(z4.string().min(1)).min(1).describe("Source zones"),
    source: z4.array(z4.string().min(1)).min(1).describe("Source addresses or 'any'"),
    source_user: z4.array(z4.string().min(1)).min(1).optional().describe("Source users or groups (e.g. ['example\\jdoe', 'cn=admins,ou=groups,dc=example,dc=com']) or 'any', 'known-user', 'unknown', 'pre-logon'. Omit for PanOS default (any)."),
    action: z4.enum(["forward", "discard", "no-pbf"]).describe("PBF action"),
    egress_interface: z4.string().optional().describe("Egress interface (required for 'forward' action)"),
    next_hop_type: z4.enum(["ip-address", "fqdn"]).optional().describe("Next-hop type (for 'forward' action)"),
    next_hop_value: z4.string().optional().describe("Next-hop IP address or FQDN value"),
    description: z4.string().max(1023).optional().describe("Optional description"),
    disabled: z4.boolean().optional().describe("Create rule in disabled state"),
    firewall: firewallName
  }, { title: "Add PBF Rule", readOnlyHint: false, destructiveHint: true }, async ({ name, from_zones, source, source_user, action, egress_interface, next_hop_type, next_hop_value, description, disabled, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/pbf/rules";
    let element = `<entry name="${xmlEscape(name)}">`;
    element += `<from><zone>${members(from_zones)}</zone></from>`;
    element += `<source>${members(source)}</source>`;
    if (source_user && source_user.length > 0)
      element += `<source-user>${members(source_user)}</source-user>`;
    element += `<action>`;
    if (action === "forward") {
      element += `<forward>`;
      if (egress_interface)
        element += `<egress-interface>${xmlEscape(egress_interface)}</egress-interface>`;
      if (next_hop_type && next_hop_value) {
        element += `<nexthop><${next_hop_type}>${xmlEscape(next_hop_value)}</${next_hop_type}></nexthop>`;
      }
      element += `</forward>`;
    } else if (action === "discard") {
      element += `<discard/>`;
    } else {
      element += `<no-pbf/>`;
    }
    element += `</action>`;
    if (description)
      element += `<description>${xmlEscape(description)}</description>`;
    if (disabled !== void 0)
      element += `<disabled>${disabled ? "yes" : "no"}</disabled>`;
    element += `</entry>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
  server2.tool("move_pbf_rule", "[MODIFIES CONFIG] Moves a PBF rule to a new position in the rulebase. Rule order determines evaluation priority. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z4.string().min(1).max(63).describe("Name of the PBF rule to move"),
    where: z4.enum(["top", "bottom", "before", "after"]).describe("Position to move the rule to"),
    destination: z4.string().optional().describe("Reference rule name (required when 'where' is 'before' or 'after')"),
    firewall: firewallName
  }, { title: "Move PBF Rule", readOnlyHint: false, destructiveHint: true }, async ({ name, where, destination, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    if ((where === "before" || where === "after") && !destination) {
      return formatResponse({ success: false, error: "'destination' is required when 'where' is 'before' or 'after'" });
    }
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/pbf/rules/entry[@name='${name}']`;
    const result = await moveConfig(xpath, where, destination, target);
    return formatResponse(result);
  });
  server2.tool("delete_pbf_rule", "[MODIFIES CONFIG] Deletes a PBF rule. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z4.string().min(1).max(63).describe("Rule name to delete"),
    firewall: firewallName
  }, { title: "Delete PBF Rule", readOnlyHint: false, destructiveHint: true }, async ({ name, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/pbf/rules/entry[@name='${name}']`;
    const result = await deleteConfig(xpath, target);
    return formatResponse(result);
  });
  server2.tool("set_pbf_rule_disabled", "[MODIFIES CONFIG] Enables or disables a PBF rule. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z4.string().min(1).max(63).describe("Rule name"),
    disabled: z4.boolean().describe("true to disable the rule, false to enable it"),
    firewall: firewallName
  }, { title: "Set PBF Rule Disabled", readOnlyHint: false, destructiveHint: true }, async ({ name, disabled, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/pbf/rules/entry[@name='${name}']`;
    const element = `<disabled>${disabled ? "yes" : "no"}</disabled>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
  server2.tool("add_qos_rule", "[MODIFIES CONFIG] Creates a new QoS policy rule. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z4.string().min(1).max(63).describe("Rule name"),
    from_zones: z4.array(z4.string().min(1)).min(1).describe("Source zones"),
    to_zones: z4.array(z4.string().min(1)).min(1).describe("Destination zones"),
    source: z4.array(z4.string().min(1)).min(1).describe("Source addresses or 'any'"),
    source_user: z4.array(z4.string().min(1)).min(1).optional().describe("Source users or groups (e.g. ['example\\jdoe', 'cn=admins,ou=groups,dc=example,dc=com']) or 'any', 'known-user', 'unknown', 'pre-logon'. Omit for PanOS default (any)."),
    destination: z4.array(z4.string().min(1)).min(1).describe("Destination addresses or 'any'"),
    application: z4.array(z4.string().min(1)).min(1).describe("Applications or 'any'"),
    service: z4.array(z4.string().min(1)).min(1).describe("Services or 'any'"),
    action_class: z4.string().min(1).max(1).describe("QoS class number (1-8)"),
    description: z4.string().max(1023).optional().describe("Optional description"),
    disabled: z4.boolean().optional().describe("Create rule in disabled state"),
    firewall: firewallName
  }, { title: "Add QoS Rule", readOnlyHint: false, destructiveHint: true }, async ({ name, from_zones, to_zones, source, source_user, destination, application, service, action_class, description, disabled, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/qos/rules";
    let element = `<entry name="${xmlEscape(name)}">`;
    element += `<from>${members(from_zones)}</from>`;
    element += `<to>${members(to_zones)}</to>`;
    element += `<source>${members(source)}</source>`;
    if (source_user && source_user.length > 0)
      element += `<source-user>${members(source_user)}</source-user>`;
    element += `<destination>${members(destination)}</destination>`;
    element += `<application>${members(application)}</application>`;
    element += `<service>${members(service)}</service>`;
    element += `<action><class>${action_class}</class></action>`;
    if (description)
      element += `<description>${xmlEscape(description)}</description>`;
    if (disabled !== void 0)
      element += `<disabled>${disabled ? "yes" : "no"}</disabled>`;
    element += `</entry>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
  server2.tool("move_qos_rule", "[MODIFIES CONFIG] Moves a QoS rule to a new position in the rulebase. Rule order determines evaluation priority. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z4.string().min(1).max(63).describe("Name of the QoS rule to move"),
    where: z4.enum(["top", "bottom", "before", "after"]).describe("Position to move the rule to"),
    destination: z4.string().optional().describe("Reference rule name (required when 'where' is 'before' or 'after')"),
    firewall: firewallName
  }, { title: "Move QoS Rule", readOnlyHint: false, destructiveHint: true }, async ({ name, where, destination, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    if ((where === "before" || where === "after") && !destination) {
      return formatResponse({ success: false, error: "'destination' is required when 'where' is 'before' or 'after'" });
    }
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/qos/rules/entry[@name='${name}']`;
    const result = await moveConfig(xpath, where, destination, target);
    return formatResponse(result);
  });
  server2.tool("delete_qos_rule", "[MODIFIES CONFIG] Deletes a QoS rule. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z4.string().min(1).max(63).describe("Rule name to delete"),
    firewall: firewallName
  }, { title: "Delete QoS Rule", readOnlyHint: false, destructiveHint: true }, async ({ name, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/qos/rules/entry[@name='${name}']`;
    const result = await deleteConfig(xpath, target);
    return formatResponse(result);
  });
  server2.tool("set_qos_rule_disabled", "[MODIFIES CONFIG] Enables or disables a QoS rule. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z4.string().min(1).max(63).describe("Rule name"),
    disabled: z4.boolean().describe("true to disable the rule, false to enable it"),
    firewall: firewallName
  }, { title: "Set QoS Rule Disabled", readOnlyHint: false, destructiveHint: true }, async ({ name, disabled, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/qos/rules/entry[@name='${name}']`;
    const element = `<disabled>${disabled ? "yes" : "no"}</disabled>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
}

// dist/tools/objects.js
import { z as z5 } from "zod";
function members2(items) {
  return items.map((i) => `<member>${xmlEscape(i)}</member>`).join("");
}
function registerObjectsTools(server2) {
  server2.tool("get_address_objects", "[READ-ONLY] Retrieves all address objects (IP addresses, ranges, FQDNs) defined on the firewall. Reads config at: /config/.../vsys/entry/address.", {
    firewall: firewallName
  }, { title: "Get Address Objects", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/address", target);
    return formatResponse(result);
  });
  server2.tool("get_address_groups", "[READ-ONLY] Retrieves all address groups that contain multiple address objects. Reads config at: /config/.../vsys/entry/address-group.", {
    firewall: firewallName
  }, { title: "Get Address Groups", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/address-group", target);
    return formatResponse(result);
  });
  server2.tool("get_service_objects", "[READ-ONLY] Retrieves all service objects (port/protocol definitions) from the firewall. Reads config at: /config/.../vsys/entry/service.", {
    firewall: firewallName
  }, { title: "Get Service Objects", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/service", target);
    return formatResponse(result);
  });
  server2.tool("get_service_groups", "[READ-ONLY] Retrieves all service groups that contain multiple service objects. Reads config at: /config/.../vsys/entry/service-group.", {
    firewall: firewallName
  }, { title: "Get Service Groups", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/service-group", target);
    return formatResponse(result);
  });
  server2.tool("get_application_filters", "[READ-ONLY] Retrieves application filters used for application-based policy rules. Reads config at: /config/.../vsys/entry/application-filter.", {
    firewall: firewallName
  }, { title: "Get Application Filters", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/application-filter", target);
    return formatResponse(result);
  });
  server2.tool("add_address_object", "[MODIFIES CONFIG] Creates an address object (IP/netmask, IP range, or FQDN). Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z5.string().min(1).max(63).describe("Address object name"),
    type: z5.enum(["ip-netmask", "ip-range", "fqdn"]).describe("Address type"),
    value: z5.string().min(1).describe("Address value (e.g. '10.0.0.0/24', '10.0.0.1-10.0.0.10', 'example.com')"),
    description: z5.string().max(1023).optional().describe("Optional description"),
    firewall: firewallName
  }, { title: "Add Address Object", readOnlyHint: false, destructiveHint: true }, async ({ name, type, value, description, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/address";
    let element = `<entry name="${xmlEscape(name)}"><${type}>${xmlEscape(value)}</${type}>`;
    if (description)
      element += `<description>${xmlEscape(description)}</description>`;
    element += `</entry>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
  server2.tool("add_address_group", "[MODIFIES CONFIG] Creates a static address group containing one or more address objects. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z5.string().min(1).max(63).describe("Address group name"),
    members: z5.array(z5.string().min(1)).min(1).describe("List of address object names to include"),
    description: z5.string().max(1023).optional().describe("Optional description"),
    firewall: firewallName
  }, { title: "Add Address Group", readOnlyHint: false, destructiveHint: true }, async ({ name, members: memberList, description, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/address-group";
    let element = `<entry name="${xmlEscape(name)}"><static>${members2(memberList)}</static>`;
    if (description)
      element += `<description>${xmlEscape(description)}</description>`;
    element += `</entry>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
  server2.tool("add_service_object", "[MODIFIES CONFIG] Creates a TCP or UDP service object with a port or port range. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z5.string().min(1).max(63).describe("Service object name"),
    protocol: z5.enum(["tcp", "udp"]).describe("Protocol"),
    port: z5.string().min(1).describe("Port number or range (e.g. '443', '8000-8080')"),
    description: z5.string().max(1023).optional().describe("Optional description"),
    firewall: firewallName
  }, { title: "Add Service Object", readOnlyHint: false, destructiveHint: true }, async ({ name, protocol, port, description, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/service";
    let element = `<entry name="${xmlEscape(name)}"><protocol><${protocol}><port>${xmlEscape(port)}</port></${protocol}></protocol>`;
    if (description)
      element += `<description>${xmlEscape(description)}</description>`;
    element += `</entry>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
  server2.tool("add_service_group", "[MODIFIES CONFIG] Creates a service group containing one or more service objects. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z5.string().min(1).max(63).describe("Service group name"),
    members: z5.array(z5.string().min(1)).min(1).describe("List of service object names to include"),
    description: z5.string().max(1023).optional().describe("Optional description"),
    firewall: firewallName
  }, { title: "Add Service Group", readOnlyHint: false, destructiveHint: true }, async ({ name, members: memberList, description, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/service-group";
    let element = `<entry name="${xmlEscape(name)}"><members>${members2(memberList)}</members>`;
    if (description)
      element += `<description>${xmlEscape(description)}</description>`;
    element += `</entry>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
  server2.tool("delete_address_object", "[MODIFIES CONFIG] Deletes an address object. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z5.string().min(1).max(63).describe("Address object name to delete"),
    firewall: firewallName
  }, { title: "Delete Address Object", readOnlyHint: false, destructiveHint: true }, async ({ name, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/address/entry[@name='${name}']`;
    const result = await deleteConfig(xpath, target);
    return formatResponse(result);
  });
  server2.tool("delete_address_group", "[MODIFIES CONFIG] Deletes an address group. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z5.string().min(1).max(63).describe("Address group name to delete"),
    firewall: firewallName
  }, { title: "Delete Address Group", readOnlyHint: false, destructiveHint: true }, async ({ name, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/address-group/entry[@name='${name}']`;
    const result = await deleteConfig(xpath, target);
    return formatResponse(result);
  });
  server2.tool("delete_service_object", "[MODIFIES CONFIG] Deletes a service object. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z5.string().min(1).max(63).describe("Service object name to delete"),
    firewall: firewallName
  }, { title: "Delete Service Object", readOnlyHint: false, destructiveHint: true }, async ({ name, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/service/entry[@name='${name}']`;
    const result = await deleteConfig(xpath, target);
    return formatResponse(result);
  });
  server2.tool("delete_service_group", "[MODIFIES CONFIG] Deletes a service group. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z5.string().min(1).max(63).describe("Service group name to delete"),
    firewall: firewallName
  }, { title: "Delete Service Group", readOnlyHint: false, destructiveHint: true }, async ({ name, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/service-group/entry[@name='${name}']`;
    const result = await deleteConfig(xpath, target);
    return formatResponse(result);
  });
  server2.tool("get_tags", "[READ-ONLY] Retrieves all tags defined on the firewall. Reads config at: /config/.../vsys/entry/tag.", {
    firewall: firewallName
  }, { title: "Get Tags", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/tag", target);
    return formatResponse(result);
  });
  server2.tool("add_tag", "[MODIFIES CONFIG] Creates a tag object. Tags can be applied to rules, objects, and other configuration elements. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z5.string().min(1).max(127).describe("Tag name"),
    color: z5.enum([
      "color1",
      "color2",
      "color3",
      "color4",
      "color5",
      "color6",
      "color7",
      "color8",
      "color9",
      "color10",
      "color11",
      "color12",
      "color13",
      "color14",
      "color15",
      "color16"
    ]).optional().describe("Tag color (color1=Red, color2=Green, color3=Blue, color4=Yellow, color5=Copper, color6=Orange, color7=Purple, color8=Gray, color9=Light Green, color10=Cyan, color11=Light Gray, color12=Blue Gray, color13=Lime, color14=Black, color15=Gold, color16=Brown)"),
    comments: z5.string().max(1023).optional().describe("Optional comments"),
    firewall: firewallName
  }, { title: "Add Tag", readOnlyHint: false, destructiveHint: true }, async ({ name, color, comments, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/tag";
    let element = `<entry name="${xmlEscape(name)}">`;
    if (color)
      element += `<color>${color}</color>`;
    if (comments)
      element += `<comments>${xmlEscape(comments)}</comments>`;
    element += `</entry>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
  server2.tool("delete_tag", "[MODIFIES CONFIG] Deletes a tag object. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z5.string().min(1).max(127).describe("Tag name to delete"),
    firewall: firewallName
  }, { title: "Delete Tag", readOnlyHint: false, destructiveHint: true }, async ({ name, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/tag/entry[@name='${name}']`;
    const result = await deleteConfig(xpath, target);
    return formatResponse(result);
  });
}

// dist/tools/nat.js
import { z as z6 } from "zod";
function members3(items) {
  return items.map((i) => `<member>${xmlEscape(i)}</member>`).join("");
}
function registerNatTools(server2) {
  server2.tool("get_nat_rules", "[READ-ONLY] Retrieves all NAT policy rules including source NAT, destination NAT, and bidirectional rules. Reads config at: /config/.../rulebase/nat/rules.", {
    firewall: firewallName
  }, { title: "Get NAT Rules", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/nat/rules", target);
    return formatResponse(result);
  });
  server2.tool("add_nat_rule", "[MODIFIES CONFIG] Creates a new NAT policy rule (source NAT, destination NAT, or both). Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z6.string().min(1).max(63).describe("NAT rule name"),
    from_zones: z6.array(z6.string().min(1)).min(1).describe("Source zones"),
    to_zones: z6.array(z6.string().min(1)).min(1).describe("Destination zones"),
    source: z6.array(z6.string().min(1)).min(1).describe("Source addresses or 'any'"),
    destination: z6.array(z6.string().min(1)).min(1).describe("Destination addresses or 'any'"),
    service: z6.string().min(1).describe("Service (e.g. 'any', 'service-http')"),
    snat_type: z6.enum(["dynamic-ip-and-port", "dynamic-ip", "static-ip"]).optional().describe("Source NAT type"),
    snat_address: z6.string().optional().describe("Source NAT translated address (address object or IP)"),
    snat_interface: z6.string().optional().describe("Source NAT interface (for dynamic-ip-and-port with interface)"),
    dnat_address: z6.string().optional().describe("Destination NAT translated address"),
    dnat_port: z6.string().optional().describe("Destination NAT translated port"),
    description: z6.string().max(1023).optional().describe("Optional description"),
    disabled: z6.boolean().optional().describe("Create rule in disabled state"),
    firewall: firewallName
  }, { title: "Add NAT Rule", readOnlyHint: false, destructiveHint: true }, async ({ name, from_zones, to_zones, source, destination, service, snat_type, snat_address, snat_interface, dnat_address, dnat_port, description, disabled, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/nat/rules";
    let element = `<entry name="${xmlEscape(name)}">`;
    element += `<from>${members3(from_zones)}</from>`;
    element += `<to>${members3(to_zones)}</to>`;
    element += `<source>${members3(source)}</source>`;
    element += `<destination>${members3(destination)}</destination>`;
    element += `<service>${xmlEscape(service)}</service>`;
    if (snat_type) {
      element += `<source-translation>`;
      if (snat_type === "dynamic-ip-and-port") {
        element += `<dynamic-ip-and-port>`;
        if (snat_interface) {
          element += `<interface-address><interface>${xmlEscape(snat_interface)}</interface></interface-address>`;
        } else if (snat_address) {
          element += `<translated-address>${members3([snat_address])}</translated-address>`;
        }
        element += `</dynamic-ip-and-port>`;
      } else if (snat_type === "dynamic-ip") {
        element += `<dynamic-ip>`;
        if (snat_address)
          element += `<translated-address>${members3([snat_address])}</translated-address>`;
        element += `</dynamic-ip>`;
      } else if (snat_type === "static-ip") {
        element += `<static-ip>`;
        if (snat_address)
          element += `<translated-address>${xmlEscape(snat_address)}</translated-address>`;
        element += `</static-ip>`;
      }
      element += `</source-translation>`;
    }
    if (dnat_address) {
      element += `<destination-translation><translated-address>${xmlEscape(dnat_address)}</translated-address>`;
      if (dnat_port)
        element += `<translated-port>${xmlEscape(dnat_port)}</translated-port>`;
      element += `</destination-translation>`;
    }
    if (description)
      element += `<description>${xmlEscape(description)}</description>`;
    if (disabled !== void 0)
      element += `<disabled>${disabled ? "yes" : "no"}</disabled>`;
    element += `</entry>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
  server2.tool("move_nat_rule", "[MODIFIES CONFIG] Moves a NAT policy rule to a new position in the rulebase. Rule order determines evaluation priority. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z6.string().min(1).max(63).describe("Name of the NAT rule to move"),
    where: z6.enum(["top", "bottom", "before", "after"]).describe("Position to move the rule to"),
    destination: z6.string().optional().describe("Reference rule name (required when 'where' is 'before' or 'after')"),
    firewall: firewallName
  }, { title: "Move NAT Rule", readOnlyHint: false, destructiveHint: true }, async ({ name, where, destination, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    if ((where === "before" || where === "after") && !destination) {
      return formatResponse({ success: false, error: "'destination' is required when 'where' is 'before' or 'after'" });
    }
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/nat/rules/entry[@name='${name}']`;
    const result = await moveConfig(xpath, where, destination, target);
    return formatResponse(result);
  });
  server2.tool("delete_nat_rule", "[MODIFIES CONFIG] Deletes a NAT policy rule. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z6.string().min(1).max(63).describe("Rule name to delete"),
    firewall: firewallName
  }, { title: "Delete NAT Rule", readOnlyHint: false, destructiveHint: true }, async ({ name, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/nat/rules/entry[@name='${name}']`;
    const result = await deleteConfig(xpath, target);
    return formatResponse(result);
  });
  server2.tool("set_nat_rule_disabled", "[MODIFIES CONFIG] Enables or disables a NAT policy rule. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z6.string().min(1).max(63).describe("Rule name"),
    disabled: z6.boolean().describe("true to disable the rule, false to enable it"),
    firewall: firewallName
  }, { title: "Set NAT Rule Disabled", readOnlyHint: false, destructiveHint: true }, async ({ name, disabled, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/nat/rules/entry[@name='${name}']`;
    const element = `<disabled>${disabled ? "yes" : "no"}</disabled>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
}

// dist/tools/userid.js
function registerUserIdTools(server2) {
  server2.tool("get_userid_mappings", "[READ-ONLY] Retrieves IP-to-user mappings from User-ID, showing which users are mapped to which IP addresses. Executes: show user ip-user-mapping all.", {
    firewall: firewallName
  }, { title: "Get User-ID Mappings", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><user><ip-user-mapping><all></all></ip-user-mapping></user></show>", target);
    return formatResponse(result);
  });
  server2.tool("get_userid_groups", "[READ-ONLY] Retrieves user groups known to the firewall via User-ID. Executes: show user group list.", {
    firewall: firewallName
  }, { title: "Get User-ID Groups", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><user><group><list></list></group></user></show>", target);
    return formatResponse(result);
  });
  server2.tool("get_userid_config", "[READ-ONLY] Retrieves User-ID configuration settings including agent configuration and group mapping. Reads config at: /config/.../vsys/entry/user-id-agent.", {
    firewall: firewallName
  }, { title: "Get User-ID Config", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/user-id-agent", target);
    return formatResponse(result);
  });
}

// dist/tools/admin.js
function registerAdminTools(server2) {
  server2.tool("get_admins", "[READ-ONLY] Retrieves all administrator accounts configured on the firewall. Reads config at: /config/mgt-config/users.", {
    firewall: firewallName
  }, { title: "Get Admins", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/mgt-config/users", target);
    return formatResponse(result);
  });
  server2.tool("get_admin_roles", "[READ-ONLY] Retrieves administrator role definitions and their permissions. Reads config at: /config/.../vsys/entry/admin-role.", {
    firewall: firewallName
  }, { title: "Get Admin Roles", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/admin-role", target);
    return formatResponse(result);
  });
  server2.tool("get_auth_profiles", "[READ-ONLY] Retrieves authentication profiles including RADIUS, LDAP, and TACACS+ configurations. Reads config at: /config/shared/authentication-profile.", {
    firewall: firewallName
  }, { title: "Get Auth Profiles", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/shared/authentication-profile", target);
    return formatResponse(result);
  });
}

// dist/tools/vpn.js
function registerVpnTools(server2) {
  server2.tool("get_ipsec_tunnels", "[READ-ONLY] Retrieves IPSec VPN tunnel status and security associations. Executes: show vpn ipsec-sa.", {
    firewall: firewallName
  }, { title: "Get IPSec Tunnels", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><vpn><ipsec-sa></ipsec-sa></vpn></show>", target);
    return formatResponse(result);
  });
  server2.tool("get_globalprotect_users", "[READ-ONLY] Retrieves currently connected GlobalProtect VPN users. Executes: show global-protect-gateway current-user.", {
    firewall: firewallName
  }, { title: "Get GlobalProtect Users", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><global-protect-gateway><current-user></current-user></global-protect-gateway></show>", target);
    return formatResponse(result);
  });
  server2.tool("get_globalprotect_config", "[READ-ONLY] Retrieves GlobalProtect gateway and portal configuration. Reads config at: /config/.../vsys/entry/global-protect.", {
    firewall: firewallName
  }, { title: "Get GlobalProtect Config", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/global-protect", target);
    return formatResponse(result);
  });
}

// dist/tools/panorama.js
import { z as z7 } from "zod";
function members4(items) {
  return items.map((i) => `<member>${xmlEscape(i)}</member>`).join("");
}
function registerPanoramaTools(server2) {
  server2.tool("panorama_get_managed_devices", "[READ-ONLY] Retrieves all firewalls managed by Panorama with their connection status. Executes: show devices all.", {
    firewall: firewallName
  }, { title: "Panorama Get Managed Devices", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><devices><all></all></devices></show>", target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_device_groups", "[READ-ONLY] Retrieves all device groups configured in Panorama. Reads config at: /config/.../device-group.", {
    firewall: firewallName
  }, { title: "Panorama Get Device Groups", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/device-group", target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_templates", "[READ-ONLY] Retrieves all templates configured in Panorama. Reads config at: /config/.../template.", {
    firewall: firewallName
  }, { title: "Panorama Get Templates", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/template", target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_template_stacks", "[READ-ONLY] Retrieves all template stacks configured in Panorama. Reads config at: /config/.../template-stack.", {
    firewall: firewallName
  }, { title: "Panorama Get Template Stacks", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/template-stack", target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_shared_address_objects", "[READ-ONLY] Retrieves shared address objects defined at Panorama level. Reads config at: /config/shared/address.", {
    firewall: firewallName
  }, { title: "Panorama Get Shared Address Objects", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/shared/address", target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_shared_address_groups", "[READ-ONLY] Retrieves shared address groups defined at Panorama level. Reads config at: /config/shared/address-group.", {
    firewall: firewallName
  }, { title: "Panorama Get Shared Address Groups", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/shared/address-group", target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_shared_service_objects", "[READ-ONLY] Retrieves shared service objects defined at Panorama level. Reads config at: /config/shared/service.", {
    firewall: firewallName
  }, { title: "Panorama Get Shared Service Objects", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/shared/service", target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_shared_service_groups", "[READ-ONLY] Retrieves shared service groups defined at Panorama level. Reads config at: /config/shared/service-group.", {
    firewall: firewallName
  }, { title: "Panorama Get Shared Service Groups", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/shared/service-group", target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_pre_rules", "[READ-ONLY] Retrieves pre-rules from a device group (rules pushed before local firewall rules). Reads config at: /config/.../device-group/entry/pre-rulebase/security/rules.", {
    device_group: deviceGroup,
    firewall: firewallName
  }, { title: "Panorama Get Pre Rules", readOnlyHint: true, destructiveHint: false }, async ({ device_group, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig(`/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='${device_group}']/pre-rulebase/security/rules`, target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_post_rules", "[READ-ONLY] Retrieves post-rules from a device group (rules pushed after local firewall rules). Reads config at: /config/.../device-group/entry/post-rulebase/security/rules.", {
    device_group: deviceGroup,
    firewall: firewallName
  }, { title: "Panorama Get Post Rules", readOnlyHint: true, destructiveHint: false }, async ({ device_group, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig(`/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='${device_group}']/post-rulebase/security/rules`, target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_device_group_nat_rules", "[READ-ONLY] Retrieves NAT rules from a device group (pre or post rulebase). Reads config at: /config/.../device-group/entry/{pre|post}-rulebase/nat/rules.", {
    device_group: deviceGroup,
    rulebase: z7.enum(["pre", "post"]).describe("Rulebase type: 'pre' or 'post'"),
    firewall: firewallName
  }, { title: "Panorama Get Device Group NAT Rules", readOnlyHint: true, destructiveHint: false }, async ({ device_group, rulebase, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig(`/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='${device_group}']/${rulebase}-rulebase/nat/rules`, target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_log_collectors", "[READ-ONLY] Retrieves log collector configuration and status from Panorama. Executes: show log-collector all.", {
    firewall: firewallName
  }, { title: "Panorama Get Log Collectors", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><log-collector><all></all></log-collector></show>", target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_collector_groups", "[READ-ONLY] Retrieves collector group configuration from Panorama. Reads config at: /config/.../log-collector-group.", {
    firewall: firewallName
  }, { title: "Panorama Get Collector Groups", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/log-collector-group", target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_push_status", "[READ-ONLY] Retrieves the status of the last configuration push to managed devices. Executes: show config push status.", {
    firewall: firewallName
  }, { title: "Panorama Get Push Status", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><config><push><status></status></push></config></show>", target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_commit_status", "[READ-ONLY] Retrieves the status of pending commits in Panorama. Executes: show jobs all.", {
    firewall: firewallName
  }, { title: "Panorama Get Commit Status", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><jobs><all></all></jobs></show>", target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_managed_device_software", "[READ-ONLY] Retrieves software and content versions on all managed firewalls. Executes: show devices all.", {
    firewall: firewallName
  }, { title: "Panorama Get Managed Device Software", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><devices><all></all></devices></show>", target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_ha_status", "[READ-ONLY] Retrieves Panorama high-availability status for Panorama HA pairs. Executes: show high-availability state.", {
    firewall: firewallName
  }, { title: "Panorama Get HA Status", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><high-availability><state></state></high-availability></show>", target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_device_group_hierarchy", "[READ-ONLY] Retrieves the device group hierarchy showing parent-child relationships. Reads config at: /config/readonly/.../device-group.", {
    firewall: firewallName
  }, { title: "Panorama Get Device Group Hierarchy", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/readonly/devices/entry[@name='localhost.localdomain']/device-group", target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_shared_security_profiles", "[READ-ONLY] Retrieves shared security profiles defined at Panorama level. Reads config at: /config/shared/profiles.", {
    firewall: firewallName
  }, { title: "Panorama Get Shared Security Profiles", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/shared/profiles", target);
    return formatResponse(result);
  });
  server2.tool("panorama_get_shared_profile_groups", "[READ-ONLY] Retrieves shared security profile groups defined at Panorama level. Reads config at: /config/shared/profile-group.", {
    firewall: firewallName
  }, { title: "Panorama Get Shared Profile Groups", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/shared/profile-group", target);
    return formatResponse(result);
  });
  server2.tool("panorama_add_pre_rule", "[MODIFIES CONFIG] Creates a security pre-rule in a Panorama device group (pushed before local firewall rules). Staged in candidate config \u2014 requires 'panorama_commit' then 'panorama_push_to_devices' to activate.", {
    device_group: deviceGroup,
    name: z7.string().min(1).max(63).describe("Rule name"),
    from_zones: z7.array(z7.string().min(1)).min(1).describe("Source zones (e.g. ['trust', 'dmz'])"),
    to_zones: z7.array(z7.string().min(1)).min(1).describe("Destination zones (e.g. ['untrust'])"),
    source: z7.array(z7.string().min(1)).min(1).describe("Source addresses or 'any'"),
    source_user: z7.array(z7.string().min(1)).min(1).optional().describe("Source users or groups (e.g. ['example\\jdoe', 'cn=admins,ou=groups,dc=example,dc=com']) or 'any', 'known-user', 'unknown', 'pre-logon'. Omit for PanOS default (any)."),
    destination: z7.array(z7.string().min(1)).min(1).describe("Destination addresses or 'any'"),
    application: z7.array(z7.string().min(1)).min(1).describe("Applications (e.g. ['web-browsing', 'ssl']) or 'any'"),
    service: z7.array(z7.string().min(1)).min(1).describe("Services (e.g. ['application-default']) or 'any'"),
    action: z7.enum(["allow", "deny", "drop", "reset-client", "reset-server", "reset-both"]).describe("Rule action"),
    log_end: z7.boolean().optional().describe("Log at session end"),
    log_start: z7.boolean().optional().describe("Log at session start"),
    profile_group: z7.string().optional().describe("Security profile group name to apply"),
    description: z7.string().max(1023).optional().describe("Optional description"),
    disabled: z7.boolean().optional().describe("Create rule in disabled state"),
    tag: z7.array(z7.string().min(1)).optional().describe("Tags to apply to the rule"),
    firewall: firewallName
  }, { title: "Panorama Add Pre Rule", readOnlyHint: false, destructiveHint: true }, async ({ device_group, name, from_zones, to_zones, source, source_user, destination, application, service, action, log_end, log_start, profile_group, description, disabled, tag, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='${device_group}']/pre-rulebase/security/rules`;
    let element = `<entry name="${xmlEscape(name)}">`;
    element += `<from>${members4(from_zones)}</from>`;
    element += `<to>${members4(to_zones)}</to>`;
    element += `<source>${members4(source)}</source>`;
    if (source_user && source_user.length > 0)
      element += `<source-user>${members4(source_user)}</source-user>`;
    element += `<destination>${members4(destination)}</destination>`;
    element += `<application>${members4(application)}</application>`;
    element += `<service>${members4(service)}</service>`;
    element += `<action>${action}</action>`;
    if (log_end !== void 0)
      element += `<log-end>${log_end ? "yes" : "no"}</log-end>`;
    if (log_start !== void 0)
      element += `<log-start>${log_start ? "yes" : "no"}</log-start>`;
    if (profile_group)
      element += `<profile-setting><group><member>${xmlEscape(profile_group)}</member></group></profile-setting>`;
    if (description)
      element += `<description>${xmlEscape(description)}</description>`;
    if (disabled !== void 0)
      element += `<disabled>${disabled ? "yes" : "no"}</disabled>`;
    if (tag && tag.length > 0)
      element += `<tag>${members4(tag)}</tag>`;
    element += `</entry>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
  server2.tool("panorama_move_pre_rule", "[MODIFIES CONFIG] Moves a security pre-rule to a new position in a Panorama device group rulebase. Staged in candidate config \u2014 requires 'panorama_commit' then 'panorama_push_to_devices' to activate.", {
    device_group: deviceGroup,
    name: z7.string().min(1).max(63).describe("Name of the pre-rule to move"),
    where: z7.enum(["top", "bottom", "before", "after"]).describe("Position to move the rule to"),
    destination: z7.string().optional().describe("Reference rule name (required when 'where' is 'before' or 'after')"),
    firewall: firewallName
  }, { title: "Panorama Move Pre Rule", readOnlyHint: false, destructiveHint: true }, async ({ device_group, name, where, destination, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    if ((where === "before" || where === "after") && !destination) {
      return formatResponse({ success: false, error: "'destination' is required when 'where' is 'before' or 'after'" });
    }
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='${device_group}']/pre-rulebase/security/rules/entry[@name='${name}']`;
    const result = await moveConfig(xpath, where, destination, target);
    return formatResponse(result);
  });
  server2.tool("panorama_delete_pre_rule", "[MODIFIES CONFIG] Deletes a security pre-rule from a Panorama device group. Staged in candidate config \u2014 requires 'panorama_commit' then 'panorama_push_to_devices' to activate.", {
    device_group: deviceGroup,
    name: z7.string().min(1).max(63).describe("Pre-rule name to delete"),
    firewall: firewallName
  }, { title: "Panorama Delete Pre Rule", readOnlyHint: false, destructiveHint: true }, async ({ device_group, name, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='${device_group}']/pre-rulebase/security/rules/entry[@name='${name}']`;
    const result = await deleteConfig(xpath, target);
    return formatResponse(result);
  });
  server2.tool("panorama_add_post_rule", "[MODIFIES CONFIG] Creates a security post-rule in a Panorama device group (pushed after local firewall rules). Staged in candidate config \u2014 requires 'panorama_commit' then 'panorama_push_to_devices' to activate.", {
    device_group: deviceGroup,
    name: z7.string().min(1).max(63).describe("Rule name"),
    from_zones: z7.array(z7.string().min(1)).min(1).describe("Source zones (e.g. ['trust', 'dmz'])"),
    to_zones: z7.array(z7.string().min(1)).min(1).describe("Destination zones (e.g. ['untrust'])"),
    source: z7.array(z7.string().min(1)).min(1).describe("Source addresses or 'any'"),
    source_user: z7.array(z7.string().min(1)).min(1).optional().describe("Source users or groups (e.g. ['example\\jdoe', 'cn=admins,ou=groups,dc=example,dc=com']) or 'any', 'known-user', 'unknown', 'pre-logon'. Omit for PanOS default (any)."),
    destination: z7.array(z7.string().min(1)).min(1).describe("Destination addresses or 'any'"),
    application: z7.array(z7.string().min(1)).min(1).describe("Applications (e.g. ['web-browsing', 'ssl']) or 'any'"),
    service: z7.array(z7.string().min(1)).min(1).describe("Services (e.g. ['application-default']) or 'any'"),
    action: z7.enum(["allow", "deny", "drop", "reset-client", "reset-server", "reset-both"]).describe("Rule action"),
    log_end: z7.boolean().optional().describe("Log at session end"),
    log_start: z7.boolean().optional().describe("Log at session start"),
    profile_group: z7.string().optional().describe("Security profile group name to apply"),
    description: z7.string().max(1023).optional().describe("Optional description"),
    disabled: z7.boolean().optional().describe("Create rule in disabled state"),
    tag: z7.array(z7.string().min(1)).optional().describe("Tags to apply to the rule"),
    firewall: firewallName
  }, { title: "Panorama Add Post Rule", readOnlyHint: false, destructiveHint: true }, async ({ device_group, name, from_zones, to_zones, source, source_user, destination, application, service, action, log_end, log_start, profile_group, description, disabled, tag, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='${device_group}']/post-rulebase/security/rules`;
    let element = `<entry name="${xmlEscape(name)}">`;
    element += `<from>${members4(from_zones)}</from>`;
    element += `<to>${members4(to_zones)}</to>`;
    element += `<source>${members4(source)}</source>`;
    if (source_user && source_user.length > 0)
      element += `<source-user>${members4(source_user)}</source-user>`;
    element += `<destination>${members4(destination)}</destination>`;
    element += `<application>${members4(application)}</application>`;
    element += `<service>${members4(service)}</service>`;
    element += `<action>${action}</action>`;
    if (log_end !== void 0)
      element += `<log-end>${log_end ? "yes" : "no"}</log-end>`;
    if (log_start !== void 0)
      element += `<log-start>${log_start ? "yes" : "no"}</log-start>`;
    if (profile_group)
      element += `<profile-setting><group><member>${xmlEscape(profile_group)}</member></group></profile-setting>`;
    if (description)
      element += `<description>${xmlEscape(description)}</description>`;
    if (disabled !== void 0)
      element += `<disabled>${disabled ? "yes" : "no"}</disabled>`;
    if (tag && tag.length > 0)
      element += `<tag>${members4(tag)}</tag>`;
    element += `</entry>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
  server2.tool("panorama_move_post_rule", "[MODIFIES CONFIG] Moves a security post-rule to a new position in a Panorama device group rulebase. Staged in candidate config \u2014 requires 'panorama_commit' then 'panorama_push_to_devices' to activate.", {
    device_group: deviceGroup,
    name: z7.string().min(1).max(63).describe("Name of the post-rule to move"),
    where: z7.enum(["top", "bottom", "before", "after"]).describe("Position to move the rule to"),
    destination: z7.string().optional().describe("Reference rule name (required when 'where' is 'before' or 'after')"),
    firewall: firewallName
  }, { title: "Panorama Move Post Rule", readOnlyHint: false, destructiveHint: true }, async ({ device_group, name, where, destination, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    if ((where === "before" || where === "after") && !destination) {
      return formatResponse({ success: false, error: "'destination' is required when 'where' is 'before' or 'after'" });
    }
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='${device_group}']/post-rulebase/security/rules/entry[@name='${name}']`;
    const result = await moveConfig(xpath, where, destination, target);
    return formatResponse(result);
  });
  server2.tool("panorama_delete_post_rule", "[MODIFIES CONFIG] Deletes a security post-rule from a Panorama device group. Staged in candidate config \u2014 requires 'panorama_commit' then 'panorama_push_to_devices' to activate.", {
    device_group: deviceGroup,
    name: z7.string().min(1).max(63).describe("Post-rule name to delete"),
    firewall: firewallName
  }, { title: "Panorama Delete Post Rule", readOnlyHint: false, destructiveHint: true }, async ({ device_group, name, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='${device_group}']/post-rulebase/security/rules/entry[@name='${name}']`;
    const result = await deleteConfig(xpath, target);
    return formatResponse(result);
  });
  server2.tool("panorama_add_device_group_nat_rule", "[MODIFIES CONFIG] Creates a NAT rule in a Panorama device group (pre or post rulebase). Staged in candidate config \u2014 requires 'panorama_commit' then 'panorama_push_to_devices' to activate.", {
    device_group: deviceGroup,
    rulebase: z7.enum(["pre", "post"]).describe("Rulebase type: 'pre' or 'post'"),
    name: z7.string().min(1).max(63).describe("NAT rule name"),
    from_zones: z7.array(z7.string().min(1)).min(1).describe("Source zones"),
    to_zones: z7.array(z7.string().min(1)).min(1).describe("Destination zones"),
    source: z7.array(z7.string().min(1)).min(1).describe("Source addresses or 'any'"),
    destination: z7.array(z7.string().min(1)).min(1).describe("Destination addresses or 'any'"),
    service: z7.string().min(1).describe("Service (e.g. 'any', 'service-http')"),
    snat_type: z7.enum(["dynamic-ip-and-port", "dynamic-ip", "static-ip"]).optional().describe("Source NAT type"),
    snat_address: z7.string().optional().describe("Source NAT translated address"),
    snat_interface: z7.string().optional().describe("Source NAT interface (for dynamic-ip-and-port)"),
    dnat_address: z7.string().optional().describe("Destination NAT translated address"),
    dnat_port: z7.string().optional().describe("Destination NAT translated port"),
    description: z7.string().max(1023).optional().describe("Optional description"),
    disabled: z7.boolean().optional().describe("Create rule in disabled state"),
    firewall: firewallName
  }, { title: "Panorama Add Device Group NAT Rule", readOnlyHint: false, destructiveHint: true }, async ({ device_group, rulebase, name, from_zones, to_zones, source, destination, service, snat_type, snat_address, snat_interface, dnat_address, dnat_port, description, disabled, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='${device_group}']/${rulebase}-rulebase/nat/rules`;
    let element = `<entry name="${xmlEscape(name)}">`;
    element += `<from>${members4(from_zones)}</from>`;
    element += `<to>${members4(to_zones)}</to>`;
    element += `<source>${members4(source)}</source>`;
    element += `<destination>${members4(destination)}</destination>`;
    element += `<service>${xmlEscape(service)}</service>`;
    if (snat_type) {
      element += `<source-translation>`;
      if (snat_type === "dynamic-ip-and-port") {
        element += `<dynamic-ip-and-port>`;
        if (snat_interface) {
          element += `<interface-address><interface>${xmlEscape(snat_interface)}</interface></interface-address>`;
        } else if (snat_address) {
          element += `<translated-address>${members4([snat_address])}</translated-address>`;
        }
        element += `</dynamic-ip-and-port>`;
      } else if (snat_type === "dynamic-ip") {
        element += `<dynamic-ip>`;
        if (snat_address)
          element += `<translated-address>${members4([snat_address])}</translated-address>`;
        element += `</dynamic-ip>`;
      } else if (snat_type === "static-ip") {
        element += `<static-ip>`;
        if (snat_address)
          element += `<translated-address>${xmlEscape(snat_address)}</translated-address>`;
        element += `</static-ip>`;
      }
      element += `</source-translation>`;
    }
    if (dnat_address) {
      element += `<destination-translation><translated-address>${xmlEscape(dnat_address)}</translated-address>`;
      if (dnat_port)
        element += `<translated-port>${xmlEscape(dnat_port)}</translated-port>`;
      element += `</destination-translation>`;
    }
    if (description)
      element += `<description>${xmlEscape(description)}</description>`;
    if (disabled !== void 0)
      element += `<disabled>${disabled ? "yes" : "no"}</disabled>`;
    element += `</entry>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
  server2.tool("panorama_move_device_group_nat_rule", "[MODIFIES CONFIG] Moves a NAT rule to a new position in a Panorama device group rulebase. Staged in candidate config \u2014 requires 'panorama_commit' then 'panorama_push_to_devices' to activate.", {
    device_group: deviceGroup,
    rulebase: z7.enum(["pre", "post"]).describe("Rulebase type: 'pre' or 'post'"),
    name: z7.string().min(1).max(63).describe("Name of the NAT rule to move"),
    where: z7.enum(["top", "bottom", "before", "after"]).describe("Position to move the rule to"),
    destination: z7.string().optional().describe("Reference rule name (required when 'where' is 'before' or 'after')"),
    firewall: firewallName
  }, { title: "Panorama Move Device Group NAT Rule", readOnlyHint: false, destructiveHint: true }, async ({ device_group, rulebase, name, where, destination, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    if ((where === "before" || where === "after") && !destination) {
      return formatResponse({ success: false, error: "'destination' is required when 'where' is 'before' or 'after'" });
    }
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='${device_group}']/${rulebase}-rulebase/nat/rules/entry[@name='${name}']`;
    const result = await moveConfig(xpath, where, destination, target);
    return formatResponse(result);
  });
  server2.tool("panorama_delete_device_group_nat_rule", "[MODIFIES CONFIG] Deletes a NAT rule from a Panorama device group. Staged in candidate config \u2014 requires 'panorama_commit' then 'panorama_push_to_devices' to activate.", {
    device_group: deviceGroup,
    rulebase: z7.enum(["pre", "post"]).describe("Rulebase type: 'pre' or 'post'"),
    name: z7.string().min(1).max(63).describe("NAT rule name to delete"),
    firewall: firewallName
  }, { title: "Panorama Delete Device Group NAT Rule", readOnlyHint: false, destructiveHint: true }, async ({ device_group, rulebase, name, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='${device_group}']/${rulebase}-rulebase/nat/rules/entry[@name='${name}']`;
    const result = await deleteConfig(xpath, target);
    return formatResponse(result);
  });
}

// dist/tools/logs.js
function registerLogsTools(server2) {
  server2.tool("get_traffic_logs", "[READ-ONLY] Retrieves recent traffic logs from the firewall using the PanOS log API (type=log). Supports filtering by query and limiting result count.", {
    nlogs: nlogsSchema,
    query: logQuery.describe("Filter query (e.g., '( addr.src in 10.0.0.0/8 )')"),
    firewall: firewallName
  }, { title: "Get Traffic Logs", readOnlyHint: true, destructiveHint: false }, async ({ nlogs, query, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeLogQuery("traffic", nlogs || 20, query, target);
    return formatResponse(result);
  });
  server2.tool("get_threat_logs", "[READ-ONLY] Retrieves recent threat logs from the firewall using the PanOS log API (type=log). Supports filtering by query and limiting result count.", {
    nlogs: nlogsSchema,
    query: logQuery.describe("Filter query (e.g., '( severity eq critical )')"),
    firewall: firewallName
  }, { title: "Get Threat Logs", readOnlyHint: true, destructiveHint: false }, async ({ nlogs, query, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeLogQuery("threat", nlogs || 20, query, target);
    return formatResponse(result);
  });
  server2.tool("get_system_logs", "[READ-ONLY] Retrieves recent system logs from the firewall using the PanOS log API (type=log). Supports filtering by query and limiting result count.", {
    nlogs: nlogsSchema,
    query: logQuery.describe("Filter query (e.g., '( severity eq critical )')"),
    firewall: firewallName
  }, { title: "Get System Logs", readOnlyHint: true, destructiveHint: false }, async ({ nlogs, query, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeLogQuery("system", nlogs || 20, query, target);
    return formatResponse(result);
  });
  server2.tool("get_config_logs", "[READ-ONLY] Retrieves recent configuration change logs from the firewall using the PanOS log API (type=log). Supports filtering by query and limiting result count.", {
    nlogs: nlogsSchema,
    query: logQuery.describe("Filter query"),
    firewall: firewallName
  }, { title: "Get Config Logs", readOnlyHint: true, destructiveHint: false }, async ({ nlogs, query, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeLogQuery("config", nlogs || 20, query, target);
    return formatResponse(result);
  });
  server2.tool("get_url_filter_logs", "[READ-ONLY] Retrieves recent URL filtering logs from the firewall using the PanOS log API (type=log&log-type=url). Shows URLs visited and actions taken (allow/block/continue/override) by URL filtering policy.", {
    nlogs: nlogsSchema,
    query: logQuery.describe("Filter query (e.g., '( action eq block )' or '( category eq malware )')"),
    firewall: firewallName
  }, { title: "Get URL Filter Logs", readOnlyHint: true, destructiveHint: false }, async ({ nlogs, query, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeLogQuery("url", nlogs || 20, query, target);
    return formatResponse(result);
  });
}

// dist/tools/threat.js
function registerThreatTools(server2) {
  server2.tool("get_wildfire_status", "[READ-ONLY] Retrieves WildFire cloud connection status and statistics. Executes: show wildfire status.", {
    firewall: firewallName
  }, { title: "Get Wildfire Status", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><wildfire><status></status></wildfire></show>", target);
    return formatResponse(result);
  });
  server2.tool("get_antivirus_version", "[READ-ONLY] Retrieves current antivirus, threat, and WildFire signature versions and release dates. Executes: show system info (extracts signature fields).", {
    firewall: firewallName
  }, { title: "Get Antivirus Version", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><system><info></info></system></show>", target);
    if (result.success && result.data?.system) {
      const system = result.data.system;
      result.data = {
        "av-version": system["av-version"],
        "av-release-date": system["av-release-date"],
        "threat-version": system["threat-version"],
        "threat-release-date": system["threat-release-date"],
        "wildfire-version": system["wildfire-version"],
        "wildfire-release-date": system["wildfire-release-date"]
      };
    }
    return formatResponse(result);
  });
  server2.tool("get_content_versions", "[READ-ONLY] Retrieves available content update versions (antivirus, applications, threats). Executes: request content upgrade info.", {
    firewall: firewallName
  }, { title: "Get Content Versions", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<request><content><upgrade><info></info></upgrade></content></request>", target);
    return formatResponse(result);
  });
  server2.tool("get_url_categories", "[READ-ONLY] Retrieves predefined URL filtering categories. Reads config at: /config/predefined/pan-url-categories.", {
    firewall: firewallName
  }, { title: "Get URL Categories", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/predefined/pan-url-categories", target);
    return formatResponse(result);
  });
}

// dist/tools/certificates.js
import { z as z8 } from "zod";
function members5(items) {
  return items.map((i) => `<member>${xmlEscape(i)}</member>`).join("");
}
function registerCertificatesTools(server2) {
  server2.tool("get_certificates", "[READ-ONLY] Retrieves SSL/TLS certificates configured on the firewall. Reads config at: /config/shared/certificate.", {
    firewall: firewallName
  }, { title: "Get Certificates", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/shared/certificate", target);
    return formatResponse(result);
  });
  server2.tool("get_decryption_rules", "[READ-ONLY] Retrieves SSL decryption policy rules. Reads config at: /config/.../rulebase/decryption/rules.", {
    firewall: firewallName
  }, { title: "Get Decryption Rules", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/decryption/rules", target);
    return formatResponse(result);
  });
  server2.tool("get_decryption_profiles", "[READ-ONLY] Retrieves SSL decryption profiles. Reads config at: /config/.../profiles/decryption.", {
    firewall: firewallName
  }, { title: "Get Decryption Profiles", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/profiles/decryption", target);
    return formatResponse(result);
  });
  server2.tool("add_decryption_rule", "[MODIFIES CONFIG] Creates a new SSL decryption policy rule. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z8.string().min(1).max(63).describe("Rule name"),
    from_zones: z8.array(z8.string().min(1)).min(1).describe("Source zones"),
    to_zones: z8.array(z8.string().min(1)).min(1).describe("Destination zones"),
    source: z8.array(z8.string().min(1)).min(1).describe("Source addresses or 'any'"),
    source_user: z8.array(z8.string().min(1)).min(1).optional().describe("Source users or groups (e.g. ['example\\jdoe', 'cn=admins,ou=groups,dc=example,dc=com']) or 'any', 'known-user', 'unknown', 'pre-logon'. Omit for PanOS default (any)."),
    destination: z8.array(z8.string().min(1)).min(1).describe("Destination addresses or 'any'"),
    service: z8.array(z8.string().min(1)).min(1).describe("Services or 'any'"),
    action: z8.enum(["decrypt", "no-decrypt"]).describe("Decrypt or pass through"),
    type: z8.enum(["ssl-forward-proxy", "ssh-proxy", "ssl-inbound-inspection"]).optional().describe("Decryption type (required when action is 'decrypt')"),
    decryption_profile: z8.string().optional().describe("Decryption profile name to apply"),
    description: z8.string().max(1023).optional().describe("Optional description"),
    disabled: z8.boolean().optional().describe("Create rule in disabled state"),
    firewall: firewallName
  }, { title: "Add Decryption Rule", readOnlyHint: false, destructiveHint: true }, async ({ name, from_zones, to_zones, source, source_user, destination, service, action, type, decryption_profile, description, disabled, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/decryption/rules";
    let element = `<entry name="${xmlEscape(name)}">`;
    element += `<from>${members5(from_zones)}</from>`;
    element += `<to>${members5(to_zones)}</to>`;
    element += `<source>${members5(source)}</source>`;
    if (source_user && source_user.length > 0)
      element += `<source-user>${members5(source_user)}</source-user>`;
    element += `<destination>${members5(destination)}</destination>`;
    element += `<service>${members5(service)}</service>`;
    element += `<action>${action}</action>`;
    if (type)
      element += `<type><${type}/></${"type"}>`;
    if (decryption_profile)
      element += `<profile>${xmlEscape(decryption_profile)}</profile>`;
    if (description)
      element += `<description>${xmlEscape(description)}</description>`;
    if (disabled !== void 0)
      element += `<disabled>${disabled ? "yes" : "no"}</disabled>`;
    element += `</entry>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
  server2.tool("move_decryption_rule", "[MODIFIES CONFIG] Moves a decryption policy rule to a new position in the rulebase. Rule order determines evaluation priority. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z8.string().min(1).max(63).describe("Name of the decryption rule to move"),
    where: z8.enum(["top", "bottom", "before", "after"]).describe("Position to move the rule to"),
    destination: z8.string().optional().describe("Reference rule name (required when 'where' is 'before' or 'after')"),
    firewall: firewallName
  }, { title: "Move Decryption Rule", readOnlyHint: false, destructiveHint: true }, async ({ name, where, destination, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    if ((where === "before" || where === "after") && !destination) {
      return formatResponse({ success: false, error: "'destination' is required when 'where' is 'before' or 'after'" });
    }
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/decryption/rules/entry[@name='${name}']`;
    const result = await moveConfig(xpath, where, destination, target);
    return formatResponse(result);
  });
  server2.tool("delete_decryption_rule", "[MODIFIES CONFIG] Deletes a decryption policy rule. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z8.string().min(1).max(63).describe("Rule name to delete"),
    firewall: firewallName
  }, { title: "Delete Decryption Rule", readOnlyHint: false, destructiveHint: true }, async ({ name, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/decryption/rules/entry[@name='${name}']`;
    const result = await deleteConfig(xpath, target);
    return formatResponse(result);
  });
  server2.tool("set_decryption_rule_disabled", "[MODIFIES CONFIG] Enables or disables a decryption policy rule. Staged in candidate config \u2014 requires 'commit' to activate.", {
    name: z8.string().min(1).max(63).describe("Rule name"),
    disabled: z8.boolean().describe("true to disable the rule, false to enable it"),
    firewall: firewallName
  }, { title: "Set Decryption Rule Disabled", readOnlyHint: false, destructiveHint: true }, async ({ name, disabled, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const xpath = `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/decryption/rules/entry[@name='${name}']`;
    const element = `<disabled>${disabled ? "yes" : "no"}</disabled>`;
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
}

// dist/tools/licenses.js
function registerLicensesTools(server2) {
  server2.tool("get_licenses", "[READ-ONLY] Retrieves license status and expiration dates for all features. Executes: request license info.", {
    firewall: firewallName
  }, { title: "Get Licenses", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<request><license><info></info></license></request>", target);
    return formatResponse(result);
  });
  server2.tool("get_license_usage", "[READ-ONLY] Retrieves license usage information including VM model, serial, capacity tier, and mode. Executes: show system info (extracts license fields).", {
    firewall: firewallName
  }, { title: "Get License Usage", readOnlyHint: true, destructiveHint: false }, async ({ firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand("<show><system><info></info></system></show>", target);
    if (result.success && result.data?.system) {
      const system = result.data.system;
      result.data = {
        "model": system["model"],
        "serial": system["serial"],
        "vm-license": system["vm-license"],
        "vm-mode": system["vm-mode"],
        "vm-cpuid": system["vm-cpuid"],
        "vm-uuid": system["vm-uuid"],
        "vm-capacity-tier": system["vm-capacity-tier"]
      };
    }
    return formatResponse(result);
  });
}

// dist/tools/config.js
import { z as z9 } from "zod";
function registerConfigTools(server2) {
  server2.tool("set_config", "[MODIFIES CONFIG] Sets or creates configuration at a specific XPath location on the firewall. Changes are staged in the candidate config and require a separate 'commit' to take effect on the running firewall.", {
    xpath: configXpath.describe(`XPath to the configuration location (e.g., '/config/devices/entry[@name="localhost.localdomain"]/vsys/entry[@name="vsys1"]/address')`),
    element: xmlElement.describe(`XML element to set at the xpath location (e.g., '<entry name="test-addr"><ip-netmask>10.0.0.1/32</ip-netmask></entry>')`),
    firewall: firewallName
  }, { title: "Set Config", readOnlyHint: false, destructiveHint: true }, async ({ xpath, element, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await setConfig(xpath, element, target);
    return formatResponse(result);
  });
  server2.tool("delete_config", "[MODIFIES CONFIG] Deletes configuration at a specific XPath location on the firewall. Changes are staged in the candidate config and require a separate 'commit' to take effect.", {
    xpath: configXpath.describe(`XPath to the configuration element to delete (e.g., '/config/devices/entry[@name="localhost.localdomain"]/vsys/entry[@name="vsys1"]/address/entry[@name="test-addr"]')`),
    firewall: firewallName
  }, { title: "Delete Config", readOnlyHint: false, destructiveHint: true }, async ({ xpath, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await deleteConfig(xpath, target);
    return formatResponse(result);
  });
  server2.tool("commit", "[MODIFIES CONFIG] Commits all pending (staged) configuration changes to the running firewall. This activates changes made by set_config/delete_config. This action affects live traffic.", {
    description: commitDescription.describe("Optional commit description/comment"),
    partial_admin: partialAdmin.describe("Commit only changes made by this admin user"),
    firewall: firewallName
  }, { title: "Commit", readOnlyHint: false, destructiveHint: true }, async ({ description, partial_admin, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    let cmd = "<commit>";
    if (description) {
      cmd += `<description>${xmlEscape(description)}</description>`;
    }
    if (partial_admin) {
      cmd += `<partial><admin><member>${xmlEscape(partial_admin)}</member></admin></partial>`;
    }
    cmd += "</commit>";
    const result = await commitConfig(cmd, target);
    return formatResponse(result);
  });
  server2.tool("panorama_commit", "[MODIFIES CONFIG] Commits pending configuration changes on Panorama. Use this before 'panorama_push_to_devices' to commit changes to device groups, templates, and shared objects. This commits on Panorama itself \u2014 it does NOT push to managed firewalls.", {
    description: commitDescription.describe("Optional commit description"),
    partial_admin: partialAdmin.describe("Commit only changes made by this admin user"),
    firewall: firewallName
  }, { title: "Panorama Commit", readOnlyHint: false, destructiveHint: true }, async ({ description, partial_admin, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    let cmd = "<commit>";
    if (description) {
      cmd += `<description>${xmlEscape(description)}</description>`;
    }
    if (partial_admin) {
      cmd += `<partial><admin><member>${xmlEscape(partial_admin)}</member></admin></partial>`;
    }
    cmd += "</commit>";
    const result = await commitConfig(cmd, target);
    return formatResponse(result);
  });
  server2.tool("panorama_push_to_devices", "[MODIFIES CONFIG] Pushes configuration from Panorama to managed firewall devices. This deploys policy and object changes to production firewalls in the specified device group. This action affects live traffic on managed devices.", {
    device_group: deviceGroup.describe("Device group name to push to"),
    description: commitDescription.describe("Optional push description"),
    include_template: z9.boolean().optional().describe("Include template stack (default: false)"),
    firewall: firewallName
  }, { title: "Panorama Push To Devices", readOnlyHint: false, destructiveHint: true }, async ({ device_group, description, include_template, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    let cmd = "<commit-all><shared-policy>";
    cmd += `<device-group><entry name="${xmlEscape(device_group)}"/></device-group>`;
    if (description) {
      cmd += `<description>${xmlEscape(description)}</description>`;
    }
    if (include_template) {
      cmd += "<include-template>yes</include-template>";
    }
    cmd += "</shared-policy></commit-all>";
    const result = await commitAll(cmd, target);
    return formatResponse(result);
  });
}

// dist/tools/utility.js
function registerUtilityTools(server2) {
  server2.tool("run_op_command", "[ADVANCED] Executes an arbitrary PanOS operational XML command. The command will be sent directly to the firewall API. Use with caution \u2014 the command could be read-only or state-modifying depending on its content.", {
    command: xmlCommand.describe("XML operational command to execute (e.g., '<show><system><info></info></system></show>')"),
    firewall: firewallName
  }, { title: "Run Op Command", readOnlyHint: false, destructiveHint: true, openWorldHint: true }, async ({ command, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await executeOpCommand(command, target);
    return formatResponse(result);
  });
  server2.tool("get_config_xpath", "[READ-ONLY] Retrieves configuration at a specific XPath location. This is a flexible read tool for querying any part of the PanOS configuration tree.", {
    xpath: configXpath.describe(`XPath to the configuration element (e.g., '/config/devices/entry[@name="localhost.localdomain"]/network')`),
    firewall: firewallName
  }, { title: "Get Config XPath", readOnlyHint: true, destructiveHint: false }, async ({ xpath, firewall }) => {
    const target = resolveTarget(firewall);
    if (isApiError(target))
      return formatResponse(target);
    const result = await getConfig(xpath, target);
    return formatResponse(result);
  });
}

// dist/index.js
var server = new McpServer({
  name: "panos-mcp",
  version: "1.3.42"
});
var _tool = server.tool.bind(server);
server.tool = function(...args) {
  const last = args.length - 1;
  const handler = args[last];
  args[last] = async (...hArgs) => {
    try {
      return await handler(...hArgs);
    } catch (error) {
      return {
        content: [{ type: "text", text: `Error: ${error instanceof Error ? error.message : String(error)}` }]
      };
    }
  };
  return _tool(...args);
};
registerFirewallTools(server);
registerSystemTools(server);
registerNetworkTools(server);
registerSecurityTools(server);
registerObjectsTools(server);
registerNatTools(server);
registerUserIdTools(server);
registerAdminTools(server);
registerVpnTools(server);
registerPanoramaTools(server);
registerLogsTools(server);
registerThreatTools(server);
registerCertificatesTools(server);
registerLicensesTools(server);
registerConfigTools(server);
registerUtilityTools(server);
async function main() {
  await loadFirewallConfig();
  if (!isKeychainAvailable()) {
    process.stderr.write("[panos-mcp] WARNING: System keychain unavailable \u2014 API keys are stored in plaintext. Install a keychain provider (macOS Keychain, libsecret on Linux, Windows Credential Manager) and re-run `panos-mcp keygen` to migrate keys to secure storage.\n");
  }
  const proxy = describeProxy();
  if (proxy) {
    console.error(`PanOS proxy: ${proxy}`);
  }
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
main().catch(console.error);
