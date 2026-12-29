import { spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { build } from "esbuild";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";

// Drives the real server over stdio, in both protocol eras.
const dir = mkdtempSync(join(process.cwd(), "node_modules/.server-test-"));
const entry = join(dir, "index.mjs");

beforeAll(async () => {
  await build({ entryPoints: ["src/index.ts"], outfile: entry, bundle: true, platform: "node", format: "esm", packages: "external" });
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

async function exchange(messages: Array<Record<string, unknown>>): Promise<any[]> {
  const env = { PATH: process.env.PATH, PANOS_FIREWALLS_CONFIG: join(dir, "none.json") };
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

  it("serves 2026-07-28 clients", async () => {
    const [discover, list] = await exchange([
      { id: 1, method: "server/discover", params: { _meta: meta } },
      { id: 2, method: "tools/list", params: { _meta: meta } },
    ]);
    expect(discover.result.supportedVersions).toContain("2026-07-28");
    expect(discover.result.instructions).toContain("list_firewalls");
    expect(list.result.tools).toHaveLength(117);
  });
});
