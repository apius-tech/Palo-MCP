import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../src/config/firewalls.js", () => ({
  getConfigError: vi.fn(() => null),
  getFirewallEntries: vi.fn(() => []),
  resolveFirewall: vi.fn(() => null),
  isMultiFirewall: vi.fn(() => false),
}));
vi.mock("../../src/api/client.js", () => ({
  executeOpCommand: vi.fn(),
  resolveTarget: vi.fn((name?: string) => ({ host: name ?? "env-host", apiKey: "SECRETKEY", verifySSL: false })),
  isApiError: (r: any) => "success" in r,
}));

import { executeOpCommand, resolveTarget } from "../../src/api/client.js";
import { getFirewallEntries, resolveFirewall } from "../../src/config/firewalls.js";
import { explainFailure } from "../../src/config/setup-help.js";
import { registerStartTools } from "../../src/tools/start.js";

async function getStarted(): Promise<any> {
  let handler: any;
  registerStartTools({ registerTool: (_: string, __: unknown, h: unknown) => (handler = h), registerPrompt: vi.fn() } as any);
  const text = (await handler({})).content[0].text;
  expect(text).not.toContain("SECRETKEY");
  return JSON.parse(text);
}
const entry = (name: string) => ({ name, host: `${name}.example.test`, verify_ssl: false });
const system = (hostname: string, model: string) => ({ success: true, data: { system: { hostname, model, "sw-version": "11.2.10" } } });

beforeEach(() => vi.stubEnv("PANOS_MCP_INSTALL", ""));
afterEach(() => {
  vi.unstubAllEnvs();
  vi.useRealTimers();
  vi.clearAllMocks();
});

describe("get_started", () => {
  it.each([
    ["plugin", ["Claude Code:", "Several firewalls:"], ["Claude Desktop:", "Other MCP clients:"]],
    ["extension", ["Claude Desktop:"], ["Claude Code:", "Several firewalls:", "Other MCP clients:"]],
    ["", ["Claude Code:", "Claude Desktop:", "Other MCP clients:", "Several firewalls:"], []],
  ])("without settings gives only the steps for this installation (%s)", async (install, present, absent) => {
    vi.stubEnv("PANOS_MCP_INSTALL", install);
    const result = await getStarted();
    expect(result.ready).toBe(false);
    const steps = result.steps.join("\n");
    expect(steps).toContain("type=keygen");
    for (const text of present) expect(steps).toContain(text);
    for (const text of absent) expect(steps).not.toContain(text);
    expect(executeOpCommand).not.toHaveBeenCalled();
  });

  it("is ready when one firewall answers, and doesn't wait long for the others", async () => {
    vi.useFakeTimers();
    vi.mocked(getFirewallEntries).mockReturnValue([entry("hq"), entry("pano"), entry("slow"), entry("nokey")]);
    vi.mocked(resolveTarget).mockImplementation(((name: string) =>
      name === "nokey" ? { success: false, error: "No API key available for firewall 'nokey'." } : { host: name, apiKey: "SECRETKEY", verifySSL: false }) as any);
    vi.mocked(executeOpCommand).mockImplementation(async (_, target) => {
      if (target!.host === "slow") return new Promise(() => {});
      return target!.host === "pano" ? system("PANO-1", "Panorama") : system("FW-HQ", "PA-460");
    });

    const pending = getStarted();
    await vi.advanceTimersByTimeAsync(15_000);
    const result = await pending;

    expect(result.ready).toBe(true);
    expect(result.firewalls.map((f: any) => [f.name, f.connected])).toEqual([["hq", true], ["pano", true], ["slow", false], ["nokey", false]]);
    expect(result.firewalls[2].what_to_do).toContain("can't reach");
    expect(result.firewalls[3].what_to_do).toContain("missing key");
    expect(result.try_asking[0]).toContain("FW-HQ");
    expect(result.try_asking.some((q: string) => q.includes("PANO-1 manage"))).toBe(true);
    vi.mocked(getFirewallEntries).mockReturnValue([]);
  });

  it("isn't ready when something other than PAN-OS answers", async () => {
    vi.mocked(getFirewallEntries).mockReturnValueOnce([entry("portal")]);
    vi.mocked(resolveTarget).mockReturnValueOnce({ host: "portal", apiKey: "SECRETKEY", verifySSL: false });
    vi.mocked(executeOpCommand).mockResolvedValueOnce({ success: true, data: "OK" });

    const result = await getStarted();
    expect(result.ready).toBe(false);
    expect(result.firewalls[0].what_to_do).toContain("Something else answered");
  });

  it("explains a failed connection of the only firewall", async () => {
    vi.mocked(resolveFirewall).mockReturnValueOnce({ name: "env", host: "env-host", api_key: "SECRETKEY", verify_ssl: false });
    vi.mocked(resolveTarget).mockReturnValue({ host: "env-host", apiKey: "SECRETKEY", verifySSL: false });
    vi.mocked(executeOpCommand).mockResolvedValue({ success: false, error: "HTTP 403 Forbidden" });

    const result = await getStarted();
    expect(result).toMatchObject({ ready: false, problem: "The firewall is configured, but the connection failed." });
    expect(result.firewalls[0].what_to_do).toContain("API key is wrong");
  });
});

it.each([
  ["Error connecting to firewall: getaddrinfo ENOTFOUND fw", "hostname can't be found"],
  ["Error connecting to firewall: connect ECONNREFUSED 10.0.0.1:443", "can't reach"],
  ["Error connecting to firewall: Timed out connecting", "can't reach"],
  ["Error connecting to firewall: self-signed certificate", "certificate isn't trusted"],
  ['PanOS API Error: "Invalid Credential"', "API key is wrong"],
  ["something else", "Check the host"],
])("explains %s", (error, expected) => expect(explainFailure(error)).toContain(expected));
