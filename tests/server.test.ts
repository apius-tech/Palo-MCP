import { spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { build } from "esbuild";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

// Drives the real server over stdio, in both protocol eras.
const dir = mkdtempSync(join(process.cwd(), "node_modules/.server-test-"));
const entry = join(dir, "index.mjs");

beforeAll(async () => {
  await build({ entryPoints: ["src/index.ts"], outfile: entry, bundle: true, platform: "node", format: "esm", packages: "external" });
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

async function exchange(messages: Array<Record<string, unknown>>, settings: Record<string, string> = {}): Promise<any[]> {
  const env = { PATH: process.env.PATH, PANOS_FIREWALLS_CONFIG: join(dir, "none.json"), ...settings };
  const child = spawn(process.execPath, [entry], { env, stdio: ["pipe", "pipe", "ignore"] });
  const expected = messages.filter((m) => "id" in m).length;
  const replies: any[] = [];
  try {
    for (const m of messages) child.stdin.write(JSON.stringify({ jsonrpc: "2.0", ...m }) + "\n");
    for await (const line of createInterface({ input: child.stdout })) {
      replies.push(JSON.parse(line));
      if (replies.length === expected) break;
    }
  } finally {
    const exited = once(child, "exit");
    if (child.exitCode === null && child.kill()) await exited;
  }
  return replies.sort((a, b) => a.id - b.id);
}

const meta = {
  "io.modelcontextprotocol/protocolVersion": "2026-07-28",
  "io.modelcontextprotocol/clientInfo": { name: "test", version: "1" },
  "io.modelcontextprotocol/clientCapabilities": {},
};

describe("stdio server", () => {
  it("serves clients that use the initialize handshake", async () => {
    const [init, list, call] = await exchange([
      { id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } } },
      { method: "notifications/initialized" },
      { id: 2, method: "tools/list" },
      { id: 3, method: "tools/call", params: { name: "get_firewall_info", arguments: {} } },
    ]);
    expect(init.result.protocolVersion).toBe("2025-06-18");
    expect(init.result.instructions).toContain("list_firewalls");
    expect(call.result.isError).toBe(true);
    expect(call.result.content[0].text).toContain("No firewall configured");

    const tools = list.result.tools;
    const manifest = JSON.parse(readFileSync("manifest.json", "utf8"));
    expect(tools.map((t: any) => t.name).sort()).toEqual(manifest.tools.map((t: any) => t.name).sort());
    for (const tool of tools) {
      expect(tool.title, tool.name).toBeTruthy();
      expect(tool.annotations.openWorldHint, tool.name).toBeTypeOf("boolean");
      expect(tool.annotations.readOnlyHint, tool.name).toBe(tool.description.startsWith("[READ-ONLY]"));
      expect(tool.annotations.destructiveHint, tool.name).toBe(!tool.annotations.readOnlyHint);
    }
  });

  const call = (id: number, name: string) => ({ id, method: "tools/call", params: { name, arguments: {}, _meta: meta } });

  it.each([
    ["no settings", {}],
    ["empty settings", { PANOS_HOST: "", PANOS_API_KEY: "" }],
    ["settings the client didn't fill in", { PANOS_HOST: "${user_config.host}", PANOS_API_KEY: "${user_config.api_key}" }],
    ["a host without a key", { PANOS_HOST: "fw.example.test" }],
  ])("guides a new user through the setup with %s", async (_, settings) => {
    const [list, info, start] = await exchange([call(1, "list_firewalls"), call(2, "get_firewall_info"), call(3, "get_started")], settings);
    const data = JSON.parse(list.result.content[0].text);
    expect(data.firewalls).toEqual([]);
    expect(data.setup).toContain("Call get_started");
    expect(info.result.content[0].text).toContain("Call get_started");
    expect(JSON.parse(start.result.content[0].text)).toMatchObject({ ready: false, problem: "No firewall is configured yet." });
  });

  it("keeps serving with a broken firewalls.json and doesn't quote its keys", async () => {
    const path = join(dir, "broken.json");
    writeFileSync(path, '{"firewalls":[{"name":"a","host":"h","api_key":"SECRETKEY" "x"}]}');
    const [list, info] = await exchange([call(1, "list_firewalls"), call(2, "get_firewall_info")], { PANOS_FIREWALLS_CONFIG: path });
    expect(JSON.parse(list.result.content[0].text).setup).toContain("isn't valid JSON");
    expect(info.result.isError).toBe(true);
    expect(info.result.content[0].text).toContain("isn't valid JSON");
    expect(JSON.stringify([list, info])).not.toContain("SECRET");

    writeFileSync(path, '{"firewalls":[{"name":"a","api_key":"SECRETKEY"}]}');
    const [missing] = await exchange([call(1, "get_firewall_info")], { PANOS_FIREWALLS_CONFIG: path });
    expect(missing.result.content[0].text).toContain("firewalls.0.host");
    expect(missing.result.content[0].text).not.toContain("SECRET");
  });

  it("serves 2026-07-28 clients", async () => {
    const [discover, list] = await exchange([
      { id: 1, method: "server/discover", params: { _meta: meta } },
      { id: 2, method: "tools/list", params: { _meta: meta } },
    ]);
    expect(discover.result.supportedVersions).toContain("2026-07-28");
    expect(discover.result.instructions).toContain("list_firewalls");
    expect(list.result.tools).toHaveLength(118);
  });
});
