import { z } from "zod";
import { readFileSync, writeFileSync, mkdirSync } from "fs";
import { join, dirname } from "path";
import { homedir } from "os";
import { getKey, setKey, isKeychainAvailable, initKeychain } from "./keychain.js";

export interface FirewallEntry {
  name: string;
  host: string;
  api_key: string;
  verify_ssl: boolean;
}

const firewallFileEntrySchema = z.object({
  name: z.string().min(1).max(63),
  host: z.string().min(1),
  api_key: z.string().optional(),
  verify_ssl: z.boolean().optional(),
});

const firewallConfigSchema = z.object({
  firewalls: z.array(firewallFileEntrySchema).min(1),
});

function sanitizeHost(host: string): string {
  return host.replace(/^https?:\/\//, "").replace(/\/+$/, "").trim();
}

/** firewalls.json entry without the key. verify_ssl is kept only when on, since off is the default. */
function toFileEntry({ name, host, verify_ssl }: { name: string; host: string; verify_ssl: boolean }) {
  return { name, host, ...(verify_ssl && { verify_ssl }) };
}

/** A client that doesn't support plugin settings passes "${user_config.host}" through unchanged. */
function envSetting(name: string): string {
  const value = (process.env[name] ?? "").trim();
  return value.startsWith("${") ? "" : value;
}

/** The firewall from the settings form or the environment, if both host and key are set. */
function envFirewall(): FirewallEntry | null {
  const host = sanitizeHost(envSetting("PANOS_HOST"));
  const api_key = envSetting("PANOS_API_KEY");
  const verify_ssl = /^(1|true)$/i.test(process.env.PANOS_VERIFY_SSL?.trim() ?? "");
  return host && api_key ? { name: "env", host, api_key, verify_ssl } : null;
}

let configError: string | null = null;

/** Why firewalls.json couldn't be used, or null. */
export function getConfigError(): string | null {
  return configError;
}

/** Leaves out the parser's own message, because it quotes the file, which can hold API keys. */
function parseConfig(raw: string, path: string) {
  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch {
    throw new Error(`${path} isn't valid JSON. Check for a missing comma, quote or bracket.`);
  }
  const parsed = firewallConfigSchema.safeParse(json);
  if (parsed.success) return parsed.data;
  const problems = parsed.error.issues.map((i) => `${i.path.join(".") || "file"}: ${i.message}`);
  throw new Error(`${path} has a problem: ${problems.join("; ")}`);
}

let entries: Array<{ name: string; host: string; verify_ssl: boolean }> = [];
const keyMap = new Map<string, string>();

const defaultConfigPath = join(homedir(), ".config", "panos-mcp", "firewalls.json");

export function getConfigPath(): string {
  return process.env.PANOS_FIREWALLS_CONFIG ?? defaultConfigPath;
}

export async function loadFirewallConfig(): Promise<void> {
  entries = [];
  keyMap.clear();
  configError = null;

  await initKeychain();

  // The desktop extension manages the one firewall from its form. A firewalls.json
  // left by another installation must not send requests to a different one.
  if (process.env.PANOS_MCP_INSTALL === "extension" && envFirewall()) return;

  const configPath = getConfigPath();

  let raw: string;
  try {
    raw = readFileSync(configPath, "utf-8");
  } catch {
    return;
  }

  let parsed: z.infer<typeof firewallConfigSchema>;
  try {
    parsed = parseConfig(raw, configPath);
  } catch (error) {
    // Keep serving: every request then reports this problem to the user.
    configError = (error as Error).message;
    process.stderr.write(`[panos-mcp] ERROR: ${configError}\n`);
    return;
  }
  const fileEntries = parsed.firewalls.map((e) => ({
    name: e.name,
    host: sanitizeHost(e.host),
    api_key: e.api_key,
    verify_ssl: e.verify_ssl ?? false,
  }));

  // Auto-migrate plaintext api_key fields to OS keychain
  if (isKeychainAvailable()) {
    const toMigrate = fileEntries.filter((e) => e.api_key);
    if (toMigrate.length > 0) {
      try {
        for (const e of toMigrate) {
          await setKey(e.name, e.api_key!);
        }
        const cleaned = { firewalls: fileEntries.map((e) => toFileEntry(e)) };
        writeFileSync(configPath, JSON.stringify(cleaned, null, 2) + "\n");
        process.stderr.write(
          `[panos-mcp] Migrated ${toMigrate.length} API key(s) to system keychain\n`
        );
      } catch (err) {
        process.stderr.write(
          `[panos-mcp] ERROR: Migration failed — ${String(err)}. Keys remain in plaintext.\n`
        );
      }
    }
  }

  entries = fileEntries.map(({ name, host, verify_ssl }) => ({ name, host, verify_ssl }));

  // Load keys into memory
  for (const e of entries) {
    if (isKeychainAvailable()) {
      const fileEntry = fileEntries.find((f) => f.name === e.name);
      const key = (await getKey(e.name)) ?? fileEntry?.api_key ?? null;
      if (key) {
        keyMap.set(e.name, key);
      } else {
        process.stderr.write(
          `[panos-mcp] WARNING: No keychain entry for firewall "${e.name}" — it will be unavailable\n`
        );
      }
    } else {
      // Fallback: read api_key directly from file entry
      const fileEntry = fileEntries.find((f) => f.name === e.name);
      if (fileEntry?.api_key) keyMap.set(e.name, fileEntry.api_key);
    }
  }

  // Not one usable key in the file, e.g. all are in a keychain this installation can't read.
  if (keyMap.size === 0 && envFirewall()) entries = [];
}

export function resolveFirewall(name?: string): FirewallEntry | null {
  if (name) {
    const e = entries.find((e) => e.name === name);
    if (!e) return null;
    const key = keyMap.get(e.name);
    if (!key) return null;
    return { ...e, api_key: key };
  }

  if (entries.length === 1) {
    const e = entries[0];
    const key = keyMap.get(e.name);
    if (!key) return null;
    return { ...e, api_key: key };
  }

  if (entries.length > 1) return null;

  // No config entries — fall back to env vars
  return envFirewall();
}

export function isMultiFirewall(): boolean {
  return entries.length > 1;
}

export function getFirewallEntries(): Array<{ name: string; host: string; verify_ssl: boolean }> {
  return entries;
}

/** Without verify_ssl, an entry that already exists keeps its setting. */
export async function saveFirewallEntry(input: Omit<FirewallEntry, "verify_ssl"> & { verify_ssl?: boolean }): Promise<void> {
  await initKeychain();
  const configPath = getConfigPath();
  mkdirSync(dirname(configPath), { recursive: true, mode: 0o700 });

  let config: { firewalls: Array<{ name: string; host: string; api_key?: string; verify_ssl?: boolean }> };
  try {
    const raw = readFileSync(configPath, "utf-8");
    config = JSON.parse(raw);
    if (!Array.isArray(config.firewalls)) config = { firewalls: [] };
  } catch {
    config = { firewalls: [] };
  }

  const saved = config.firewalls.find((e) => e.name === input.name);
  const entry: FirewallEntry = {
    ...input,
    host: sanitizeHost(input.host),
    verify_ssl: input.verify_ssl ?? saved?.verify_ssl ?? false,
  };

  if (isKeychainAvailable()) {
    await setKey(entry.name, entry.api_key);
    const fileEntry = toFileEntry(entry);
    const idx = config.firewalls.findIndex((e) => e.name === entry.name);
    if (idx >= 0) config.firewalls[idx] = fileEntry;
    else config.firewalls.push(fileEntry);
  } else {
    const idx = config.firewalls.findIndex((e) => e.name === entry.name);
    if (idx >= 0) config.firewalls[idx] = { ...toFileEntry(entry), api_key: entry.api_key };
    else config.firewalls.push({ ...toFileEntry(entry), api_key: entry.api_key });
  }

  writeFileSync(configPath, JSON.stringify(config, null, 2) + "\n", { mode: 0o600 });

  // Update in-memory state directly (avoids re-reading file and keychain)
  const memIdx = entries.findIndex((e) => e.name === entry.name);
  if (memIdx >= 0) entries[memIdx] = { name: entry.name, host: entry.host, verify_ssl: entry.verify_ssl };
  else entries.push({ name: entry.name, host: entry.host, verify_ssl: entry.verify_ssl });
  keyMap.set(entry.name, entry.api_key);
}
