import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createServer, type Server } from "http";
import { connect, type AddressInfo } from "net";
import type { TLSSocket } from "tls";

vi.mock("../../src/config/firewalls.js", () => ({
  resolveFirewall: vi.fn(),
  isMultiFirewall: vi.fn(),
  getConfigError: vi.fn(() => null),
  getFirewallEntries: vi.fn(() => []),
}));

vi.mock("../../src/api/proxy.js", () => ({
  connectTo: vi.fn(),
  describeProxy: vi.fn(),
}));

import { getConfigError, getFirewallEntries, resolveFirewall, isMultiFirewall } from "../../src/config/firewalls.js";
import { connectTo, describeProxy } from "../../src/api/proxy.js";
import {
  commitAll,
  commitConfig,
  deleteConfig,
  executeLogQuery,
  executeOpCommand,
  generateApiKey,
  getConfig,
  moveConfig,
  resolveTarget,
  setConfig,
  type ApiResponse,
  type FirewallTarget,
} from "../../src/api/client.js";
import { NOT_CONFIGURED } from "../../src/config/setup-help.js";

const target: FirewallTarget = {
  host: "firewall.example.test",
  apiKey: "test-api-key",
  verifySSL: true,
};
const origin = `https://${target.host}`;
const cmd = "<show><session><all><filter>VPN + guest &amp; staff</filter></all></session></show>";
const xpath = "/config/shared/address/entry[@name='office & lab']";
const element = '<entry name="office &amp; lab"><description>VPN + guest</description></entry>';
const apiErrorXml = '<response status="error" code="7"><msg><line>Invalid XPath</line></msg></response>';
const apiError = { success: false, error: 'PanOS API Error: {"line":"Invalid XPath"}' };
const noTargetError = {
  success: false,
  error: NOT_CONFIGURED,
};

function successXml(result: string) {
  return `<response status="success"><result>${result}</result></response>`;
}

type Reply = { status: number; body: string } | { error: Error };
interface Expected {
  query: Record<string, string>;
  apiKey: string | null;
  reply?: Reply;
}

let server: Server;
let expected: Expected[];
let unexpected: string[];

// Queue one expected request. Config, proxy and TLS are stubbed: connectTo()
// returns a plain socket to a local server. HTTP and XML parsing stay real.
function intercept(query: Record<string, string>, apiKey: string | null = target.apiKey) {
  const entry: Expected = { query, apiKey };
  expected.push(entry);
  return {
    reply: (status: number, body: string) => void (entry.reply = { status, body }),
    replyWithError: (error: Error) => void (entry.reply = { error }),
  };
}

beforeEach(async () => {
  vi.resetAllMocks();
  expected = [];
  unexpected = [];
  server = createServer((req, res) => {
    const url = new URL(req.url!, origin);
    const next = expected.shift();
    const actual = { method: req.method, host: req.headers.host, path: url.pathname, key: req.headers["x-pan-key"] ?? null, query: Object.fromEntries(url.searchParams) };
    const wanted = next && { method: "GET", host: target.host, path: "/api/", key: next.apiKey, query: next.query };
    if (!next?.reply || "error" in next.reply || JSON.stringify(actual) !== JSON.stringify(wanted)) {
      unexpected.push(JSON.stringify(actual));
      res.writeHead(500).end();
      return;
    }
    res.writeHead(next.reply.status).end(next.reply.body);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  vi.mocked(connectTo).mockImplementation(async () => {
    const reply = expected[0]?.reply;
    if (reply && "error" in reply) {
      expected.shift();
      throw reply.error;
    }
    return connect((server.address() as AddressInfo).port, "127.0.0.1") as unknown as TLSSocket;
  });
  vi.mocked(describeProxy).mockReturnValue(null);
  vi.mocked(isMultiFirewall).mockReturnValue(false);
  vi.mocked(resolveFirewall).mockReturnValue(null);
});

afterEach(async () => {
  vi.useRealTimers();
  await new Promise((resolve) => server.close(resolve));
  expect(unexpected).toEqual([]);
  expect(expected).toEqual([]);
});

describe("resolveTarget", () => {
  it("requires a name when multiple firewalls are configured", () => {
    vi.mocked(isMultiFirewall).mockReturnValue(true);

    expect(resolveTarget()).toEqual({
      success: false,
      error: "Multiple firewalls configured. The 'firewall' parameter is required — use list_firewalls to see available names.",
    });
    expect(resolveFirewall).not.toHaveBeenCalled();
  });

  it("resolves a named firewall with its own API key and TLS setting", () => {
    vi.mocked(isMultiFirewall).mockReturnValue(true);
    vi.mocked(resolveFirewall).mockReturnValue({
      name: "branch",
      host: target.host,
      api_key: target.apiKey,
      verify_ssl: true,
    });

    expect(resolveTarget("branch")).toEqual(target);
    expect(resolveFirewall).toHaveBeenCalledWith("branch");
  });

  it("resolves a single firewall without a name", () => {
    vi.mocked(resolveFirewall).mockReturnValue({
      name: "lab",
      host: target.host,
      api_key: target.apiKey,
      verify_ssl: false,
    });

    expect(resolveTarget()).toEqual({ ...target, verifySSL: false });
  });

  it.each([undefined, "lab"])("explains an entry without a key (firewall: %s)", (name) => {
    vi.mocked(getFirewallEntries).mockReturnValueOnce([{ name: "lab", host: target.host, verify_ssl: false }]);

    expect(resolveTarget(name)).toMatchObject({ success: false, error: expect.stringContaining("No API key available for firewall 'lab'") });
  });

  it("reports a broken firewalls.json before anything else", () => {
    vi.mocked(getConfigError).mockReturnValueOnce("firewalls.json isn't valid JSON");

    expect(resolveTarget()).toEqual({ success: false, error: "firewalls.json isn't valid JSON" });
    expect(resolveFirewall).not.toHaveBeenCalled();
  });

  it("reports an unknown firewall name", () => {
    expect(resolveTarget("missing")).toEqual({
      success: false,
      error: "Firewall 'missing' not found. Use list_firewalls to see available names.",
    });
  });

  it("reports missing configuration", () => {
    expect(resolveTarget()).toEqual(noTargetError);
  });
});

const requests: Array<{
  name: string;
  query: Record<string, string>;
  call: (target?: FirewallTarget) => Promise<ApiResponse>;
}> = [
  {
    name: "executeOpCommand",
    query: { type: "op", cmd },
    call: (t) => executeOpCommand(cmd, t),
  },
  {
    name: "getConfig",
    query: { type: "config", action: "get", xpath },
    call: (t) => getConfig(xpath, t),
  },
  {
    name: "setConfig",
    query: { type: "config", action: "set", xpath, element },
    call: (t) => setConfig(xpath, element, t),
  },
  {
    name: "deleteConfig",
    query: { type: "config", action: "delete", xpath },
    call: (t) => deleteConfig(xpath, t),
  },
  {
    name: "moveConfig before a named rule",
    query: { type: "config", action: "move", xpath, where: "before", dst: "Allow & inspect + VPN" },
    call: (t) => moveConfig(xpath, "before", "Allow & inspect + VPN", t),
  },
  {
    name: "moveConfig to the top",
    query: { type: "config", action: "move", xpath, where: "top" },
    call: (t) => moveConfig(xpath, "top", undefined, t),
  },
  {
    name: "commitConfig",
    query: { type: "commit", cmd },
    call: (t) => commitConfig(cmd, t),
  },
  {
    name: "commitAll",
    query: { type: "commit", action: "all", cmd },
    call: (t) => commitAll(cmd, t),
  },
];

describe("API requests", () => {
  it.each(requests)("$name sends encoded parameters and authenticates with X-PAN-KEY", async ({ query, call }) => {
    intercept(query).reply(200, successXml("<message>accepted</message>"));

    expect(await call(target)).toEqual({ success: true, data: { message: "accepted" } });
    expect(resolveFirewall).not.toHaveBeenCalled();
    expect(connectTo).toHaveBeenCalledOnce();
    const [url, verifySSL] = vi.mocked(connectTo).mock.calls[0];
    expect(new URL(url).origin).toBe(origin);
    expect(Object.fromEntries(new URL(url).searchParams)).toEqual(query);
    expect(verifySSL).toBe(true);
  });

  it.each(requests)("$name uses the configured target when none is supplied", async ({ query, call }) => {
    vi.mocked(resolveFirewall).mockReturnValue({
      name: "lab",
      host: target.host,
      api_key: target.apiKey,
      verify_ssl: false,
    });
    intercept(query).reply(200, '<response status="success"/>');

    expect(await call()).toEqual({ success: true, data: "OK" });
    expect(resolveFirewall).toHaveBeenCalledWith(undefined);
    expect(connectTo).toHaveBeenCalledWith(expect.any(String), false);
  });

  it.each(requests)("$name stops before dispatch when no target is configured", async ({ call }) => {
    expect(await call()).toEqual(noTargetError);
    expect(connectTo).not.toHaveBeenCalled();
  });

  it("generates an API key with encoded credentials and no existing API-key header", async () => {
    intercept({ type: "keygen", user: "lab admin+test", password: "p&ss=word+#%" }, null)
      .reply(200, successXml("<key>generated-key</key>"));

    expect(await generateApiKey(target.host, "lab admin+test", "p&ss=word+#%")).toEqual({
      success: true,
      data: { key: "generated-key" },
    });
    expect(connectTo).toHaveBeenCalledWith(expect.any(String), false);
  });
});

describe("API responses", () => {
  const query = { type: "op", cmd };

  it("parses XML result data including attributes and repeated entries", async () => {
    intercept(query).reply(200, successXml('<entry name="first"><count>2</count></entry><entry name="second"><count>3</count></entry>'));

    expect(await executeOpCommand(cmd, target)).toEqual({
      success: true,
      data: { entry: [{ "@_name": "first", count: 2 }, { "@_name": "second", count: 3 }] },
    });
  });

  it("returns success messages when the response has no result", async () => {
    intercept(query).reply(200, '<response status="success"><msg>Command succeeded</msg></response>');

    expect(await executeOpCommand(cmd, target)).toEqual({ success: true, data: "Command succeeded" });
  });

  it("reports HTTP errors without treating their body as a successful response", async () => {
    intercept(query).reply(403, successXml("<message>not authorized</message>"));

    expect(await executeOpCommand(cmd, target)).toEqual({ success: false, error: "HTTP 403 Forbidden" });
  });

  it("doesn't follow redirects, so the API key stays with the configured host", async () => {
    intercept(query).reply(302, "");

    expect(await executeOpCommand(cmd, target)).toEqual({ success: false, error: "HTTP 302 Found" });
  });

  it("reports PAN-OS errors returned with HTTP 200", async () => {
    intercept(query).reply(200, apiErrorXml);

    expect(await executeOpCommand(cmd, target)).toEqual(apiError);
  });

  it("reports XML parsing errors", async () => {
    intercept(query).reply(200, '<response status="success"><result><![CDATA[unterminated');

    expect(await executeOpCommand(cmd, target)).toEqual({
      success: false,
      error: expect.stringContaining("Failed to parse XML response:"),
    });
  });

  it("includes the connection cause and proxy context in transport errors", async () => {
    vi.mocked(describeProxy).mockReturnValue("http://user:***@proxy.example.test:3128 (from HTTPS_PROXY)");
    intercept(query).replyWithError(new Error("connection refused"));

    expect(await executeOpCommand(cmd, target)).toEqual({
      success: false,
      error: "Error connecting to firewall: connection refused [via http://user:***@proxy.example.test:3128 (from HTTPS_PROXY)]",
    });
  });
});

describe("log queries", () => {
  const query = "( addr.src in 10.0.0.0/8 ) and ( app eq 'ssl' )";
  const submit = { type: "log", "log-type": "traffic", nlogs: "20", query };
  const poll = { type: "log", action: "get", "job-id": "42" };

  beforeEach(() => {
    // Only the client's polling clock is faked; the local server runs in real time.
    vi.useFakeTimers({ toFake: ["setTimeout", "Date"] });
  });

  async function finishPolling(pending: ReturnType<typeof executeLogQuery>) {
    let done = false;
    const settled = pending.finally(() => (done = true));
    while (!done) {
      await vi.runAllTimersAsync();
      await new Promise((resolve) => setImmediate(resolve));
    }
    return settled;
  }

  it("polls pending jobs until FIN and returns their logs", async () => {
    intercept(submit).reply(200, successXml("<job>42</job>"));
    intercept(poll).reply(200, successXml("<job><status>PEND</status></job>"));
    intercept(poll).reply(200, successXml("<job><status>ACT</status></job>"));
    intercept(poll).reply(200, successXml('<job><status>FIN</status></job><log><logs count="1" progress="100"><entry><action>allow</action></entry></logs></log>'));

    const pending = executeLogQuery("traffic", 20, query, target);
    while (!vi.getTimerCount()) await new Promise((resolve) => setImmediate(resolve));
    expect(connectTo).toHaveBeenCalledOnce();
    await vi.advanceTimersByTimeAsync(999);
    expect(connectTo).toHaveBeenCalledOnce();
    await vi.advanceTimersByTimeAsync(1);
    expect(connectTo).toHaveBeenCalledTimes(2);

    expect(await finishPolling(pending)).toEqual({
      success: true,
      data: { "@_count": "1", "@_progress": "100", entry: { action: "allow" } },
    });
    expect(connectTo).toHaveBeenCalledTimes(4);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("accepts progress=100 without a job status and omits an absent filter", async () => {
    intercept({ type: "log", "log-type": "url", nlogs: "5" }).reply(200, successXml("<job>42</job>"));
    intercept(poll).reply(200, successXml('<log><logs count="0" progress="100"/></log>'));

    expect(await finishPolling(executeLogQuery("url", 5, undefined, target))).toEqual({
      success: true,
      data: { "@_count": "0", "@_progress": "100" },
    });
    expect(connectTo).toHaveBeenCalledTimes(2);
  });

  it("does not poll when submission returns no job ID", async () => {
    intercept(submit).reply(200, successXml("<message>no job</message>"));

    expect(await executeLogQuery("traffic", 20, query, target)).toEqual({
      success: false,
      error: "No job ID returned from log query",
    });
    expect(connectTo).toHaveBeenCalledOnce();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("returns submission errors without polling", async () => {
    intercept(submit).reply(200, apiErrorXml);

    expect(await executeLogQuery("traffic", 20, query, target)).toEqual(apiError);
    expect(connectTo).toHaveBeenCalledOnce();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("reports a submission transport failure", async () => {
    intercept(submit).replyWithError(new Error("connection refused"));

    expect(await executeLogQuery("traffic", 20, query, target)).toEqual({
      success: false,
      error: "Error submitting log query: connection refused",
    });
    expect(vi.getTimerCount()).toBe(0);
  });

  it("stops polling on an API error", async () => {
    intercept(submit).reply(200, successXml("<job>42</job>"));
    intercept(poll).reply(200, apiErrorXml);

    expect(await finishPolling(executeLogQuery("traffic", 20, query, target))).toEqual(apiError);
    expect(connectTo).toHaveBeenCalledTimes(2);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("reports a polling transport failure", async () => {
    intercept(submit).reply(200, successXml("<job>42</job>"));
    intercept(poll).replyWithError(new Error("connection refused"));

    expect(await finishPolling(executeLogQuery("traffic", 20, query, target))).toEqual({
      success: false,
      error: "Error polling log results: connection refused",
    });
    expect(vi.getTimerCount()).toBe(0);
  });

  it("times out after 30 pending polls without leaving a timer behind", async () => {
    intercept(submit).reply(200, successXml("<job>42</job>"));
    for (let i = 0; i < 30; i++) intercept(poll).reply(200, successXml("<job><status>ACT</status></job>"));

    const startedAt = Date.now();
    expect(await finishPolling(executeLogQuery("traffic", 20, query, target))).toEqual({
      success: false,
      error: "Log query timed out after 30 seconds (job 42)",
    });
    expect(connectTo).toHaveBeenCalledTimes(31);
    expect(Date.now() - startedAt).toBe(30_000);
    expect(vi.getTimerCount()).toBe(0);
  });
});
