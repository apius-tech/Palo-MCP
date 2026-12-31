import { request } from "http";
import type { CallToolResult } from "@modelcontextprotocol/server";
import { XMLParser } from "fast-xml-parser";
import { getConfigError, getFirewallEntries, resolveFirewall, isMultiFirewall } from "../config/firewalls.js";
import { NOT_CONFIGURED } from "../config/setup-help.js";
import { connectTo, describeProxy } from "./proxy.js";

const xmlParser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
});

export interface ApiResponse {
  success: boolean;
  data?: any;
  error?: string;
}

export interface FirewallTarget {
  host: string;
  apiKey: string;
  verifySSL: boolean;
}

export function resolveTarget(firewallParam?: string): FirewallTarget | ApiResponse {
  const configError = getConfigError();
  if (configError) return { success: false, error: configError };

  if (isMultiFirewall() && !firewallParam) {
    return {
      success: false,
      error: "Multiple firewalls configured. The 'firewall' parameter is required — use list_firewalls to see available names.",
    };
  }

  const entry = resolveFirewall(firewallParam);
  if (!entry) {
    const entries = getFirewallEntries();
    const keyless = firewallParam ? entries.find((e) => e.name === firewallParam) : entries[0];
    if (keyless) {
      return {
        success: false,
        error: `No API key available for firewall '${keyless.name}'. If its key is in the system keychain, the Claude plugin can't read it: have the user add "api_key" to that entry in firewalls.json, in an editor and not in the conversation.`,
      };
    }
    if (firewallParam) {
      return {
        success: false,
        error: `Firewall '${firewallParam}' not found. Use list_firewalls to see available names.`,
      };
    }
    return {
      success: false,
      error: NOT_CONFIGURED,
    };
  }

  return { host: entry.host, apiKey: entry.api_key, verifySSL: entry.verify_ssl };
}

export function isApiError(result: FirewallTarget | ApiResponse): result is ApiResponse {
  return "success" in result && !(result as any).host;
}

function connectError(error: unknown): string {
  const msg = error instanceof Error ? error.message : String(error);
  const cause = error instanceof Error && error.cause;
  const causeStr = cause instanceof Error ? cause.message : cause ? String(cause) : null;
  const proxy = describeProxy();
  const proxyStr = proxy ? ` [via ${proxy}]` : "";
  return `Error connecting to firewall: ${msg}${causeStr ? ` (${causeStr})` : ""}${proxyStr}`;
}

const RESPONSE_TIMEOUT_MS = 300_000;

interface HttpResponse {
  status: number;
  statusText: string;
  body: string;
}

/** GET over a TLS connection from connectTo(). Doesn't follow redirects, so the API key only goes to the configured host. */
async function httpsGet(url: string, headers: Record<string, string>, verifySSL: boolean): Promise<HttpResponse> {
  const { host, pathname, search } = new URL(url);
  const socket = await connectTo(url, verifySSL);
  return new Promise((resolve, reject) => {
    // http, not https: the socket already does TLS.
    const req = request({ path: pathname + search, headers: { host, accept: "*/*", ...headers }, createConnection: () => socket });
    req.setTimeout(RESPONSE_TIMEOUT_MS, () => req.destroy(new Error("Timed out waiting for the response")));
    req.on("error", reject);
    req.on("response", (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (chunk: Buffer) => chunks.push(chunk));
      res.on("error", reject);
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, statusText: res.statusMessage ?? "", body: Buffer.concat(chunks).toString("utf8") })
      );
    });
    req.end();
  });
}

async function makeRequest(url: string, apiKey = "", verifySSL = false): Promise<ApiResponse> {
  const response = await httpsGet(url, apiKey ? { "X-PAN-KEY": apiKey } : {}, verifySSL);

  if (response.status < 200 || response.status > 299) {
    return {
      success: false,
      error: `HTTP ${response.status} ${response.statusText}`,
    };
  }

  let parsed: any;
  try {
    parsed = xmlParser.parse(response.body);
  } catch (err) {
    return {
      success: false,
      error: `Failed to parse XML response: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (parsed.response?.["@_status"] === "error") {
    return {
      success: false,
      error: `PanOS API Error: ${JSON.stringify(parsed.response.msg || parsed.response)}`,
    };
  }

  return {
    success: true,
    data: parsed.response?.result ?? parsed.response?.msg ?? "OK",
  };
}

export async function generateApiKey(host: string, username: string, password: string): Promise<ApiResponse> {
  const url = `https://${host}/api/?type=keygen&user=${encodeURIComponent(username)}&password=${encodeURIComponent(password)}`;

  try {
    const result = await makeRequest(url);
    if (result.success && result.data?.key) {
      return { success: true, data: { key: result.data.key } };
    }
    return result;
  } catch (error) {
    return {
      success: false,
      error: connectError(error),
    };
  }
}

export async function executeOpCommand(cmd: string, target?: FirewallTarget): Promise<ApiResponse> {
  if (!target) {
    const resolved = resolveTarget();
    if (isApiError(resolved)) return resolved;
    target = resolved;
  }

  const url = `https://${target.host}/api/?type=op&cmd=${encodeURIComponent(cmd)}`;

  try {
    return await makeRequest(url, target.apiKey, target.verifySSL);
  } catch (error) {
    return {
      success: false,
      error: connectError(error),
    };
  }
}

export async function executeLogQuery(
  logType: string,
  nlogs: number,
  query: string | undefined,
  target: FirewallTarget
): Promise<ApiResponse> {
  // Step 1: Submit log query (type=log)
  let url = `https://${target.host}/api/?type=log&log-type=${encodeURIComponent(logType)}&nlogs=${nlogs}`;
  if (query) {
    url += `&query=${encodeURIComponent(query)}`;
  }

  let submitResult: ApiResponse;
  try {
    submitResult = await makeRequest(url, target.apiKey, target.verifySSL);
  } catch (error) {
    return {
      success: false,
      error: `Error submitting log query: ${error instanceof Error ? error.message : String(error)}`,
    };
  }

  if (!submitResult.success) return submitResult;

  const jobId = submitResult.data?.job;
  if (!jobId) {
    return { success: false, error: "No job ID returned from log query" };
  }

  // Step 2: Poll for results (type=log&action=get)
  const pollUrl = `https://${target.host}/api/?type=log&action=get&job-id=${jobId}`;
  const maxAttempts = 30;
  const pollIntervalMs = 1000;

  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));

    let pollResult: ApiResponse;
    try {
      pollResult = await makeRequest(pollUrl, target.apiKey, target.verifySSL);
    } catch (error) {
      return {
        success: false,
        error: `Error polling log results: ${error instanceof Error ? error.message : String(error)}`,
      };
    }

    if (!pollResult.success) return pollResult;

    const status = pollResult.data?.job?.status || pollResult.data?.log?.logs?.["@_progress"];
    if (status === "FIN" || pollResult.data?.log?.logs?.["@_progress"] === "100") {
      return { success: true, data: pollResult.data?.log?.logs };
    }
  }

  return { success: false, error: `Log query timed out after ${maxAttempts} seconds (job ${jobId})` };
}

export async function getConfig(xpath: string, target?: FirewallTarget): Promise<ApiResponse> {
  if (!target) {
    const resolved = resolveTarget();
    if (isApiError(resolved)) return resolved;
    target = resolved;
  }

  const url = `https://${target.host}/api/?type=config&action=get&xpath=${encodeURIComponent(xpath)}`;

  try {
    return await makeRequest(url, target.apiKey, target.verifySSL);
  } catch (error) {
    return {
      success: false,
      error: connectError(error),
    };
  }
}

export async function setConfig(xpath: string, element: string, target?: FirewallTarget): Promise<ApiResponse> {
  if (!target) {
    const resolved = resolveTarget();
    if (isApiError(resolved)) return resolved;
    target = resolved;
  }

  const url = `https://${target.host}/api/?type=config&action=set&xpath=${encodeURIComponent(xpath)}&element=${encodeURIComponent(element)}`;

  try {
    return await makeRequest(url, target.apiKey, target.verifySSL);
  } catch (error) {
    return {
      success: false,
      error: connectError(error),
    };
  }
}

export async function deleteConfig(xpath: string, target?: FirewallTarget): Promise<ApiResponse> {
  if (!target) {
    const resolved = resolveTarget();
    if (isApiError(resolved)) return resolved;
    target = resolved;
  }

  const url = `https://${target.host}/api/?type=config&action=delete&xpath=${encodeURIComponent(xpath)}`;

  try {
    return await makeRequest(url, target.apiKey, target.verifySSL);
  } catch (error) {
    return {
      success: false,
      error: connectError(error),
    };
  }
}

export async function moveConfig(xpath: string, where: string, dst?: string, target?: FirewallTarget): Promise<ApiResponse> {
  if (!target) {
    const resolved = resolveTarget();
    if (isApiError(resolved)) return resolved;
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
      error: connectError(error),
    };
  }
}

export async function commitConfig(cmd: string, target?: FirewallTarget): Promise<ApiResponse> {
  if (!target) {
    const resolved = resolveTarget();
    if (isApiError(resolved)) return resolved;
    target = resolved;
  }

  const url = `https://${target.host}/api/?type=commit&cmd=${encodeURIComponent(cmd)}`;

  try {
    return await makeRequest(url, target.apiKey, target.verifySSL);
  } catch (error) {
    return {
      success: false,
      error: connectError(error),
    };
  }
}

export async function commitAll(cmd: string, target?: FirewallTarget): Promise<ApiResponse> {
  if (!target) {
    const resolved = resolveTarget();
    if (isApiError(resolved)) return resolved;
    target = resolved;
  }

  const url = `https://${target.host}/api/?type=commit&action=all&cmd=${encodeURIComponent(cmd)}`;

  try {
    return await makeRequest(url, target.apiKey, target.verifySSL);
  } catch (error) {
    return {
      success: false,
      error: connectError(error),
    };
  }
}

export function formatResponse(result: ApiResponse): CallToolResult {
  if (!result.success) {
    return {
      content: [{ type: "text", text: `Error: ${result.error}` }],
      isError: true,
    };
  }

  return {
    content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }],
  };
}
