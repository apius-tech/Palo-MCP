import { request as httpRequest } from "http";
import { request as httpsRequest } from "https";
import { connect as netConnect, isIP, type Socket } from "net";
import { connect as tlsConnect, type TLSSocket } from "tls";
import { SocksClient } from "socks";

/**
 * Proxy support for PanOS API requests.
 *
 * Resolution order (first non-empty wins):
 *   1. PANOS_PROXY         — explicit override, used regardless of NO_PROXY
 *   2. HTTPS_PROXY / https_proxy
 *   3. HTTP_PROXY  / http_proxy
 *   4. ALL_PROXY   / all_proxy
 *
 * Supported URL schemes:
 *   - http://[user:pass@]host:port   — HTTP CONNECT proxy
 *   - https://[user:pass@]host:port  — HTTPS CONNECT proxy (TLS to proxy)
 *   - socks5://[user:pass@]host:port — SOCKS5, client-side DNS
 *   - socks5h://[user:pass@]host:port — SOCKS5, proxy-side DNS (recommended)
 *   - socks4://[user@]host:port      — SOCKS4
 *   - socks4a://[user@]host:port     — SOCKS4a (proxy-side DNS)
 *
 * PANOS_IGNORE_AMBIENT_PROXY_AUTH=1 drops user:pass from the general-purpose
 * variables (2-4), so only credentials given to this server in PANOS_PROXY are
 * ever sent. The Claude plugin sets it.
 *
 * The certificate of an https:// proxy is checked; PANOS_PROXY_VERIFY_SSL=0
 * turns that off for a self-signed one.
 *
 * NO_PROXY (comma-separated): bypassed unless PANOS_PROXY is set. Entries may be
 * exact hostnames, suffixes (".example.com" or "example.com"), or "*" to bypass all.
 */

export type ProxyScheme = "http" | "https" | "socks5" | "socks5h" | "socks4" | "socks4a";

export interface ParsedProxy {
  scheme: ProxyScheme;
  host: string;
  port: number;
  username?: string;
  password?: string;
  /** Source env var the proxy came from, for diagnostics. */
  source: string;
  /** True if NO_PROXY should be ignored (PANOS_PROXY override). */
  forced: boolean;
}

const SCHEME_DEFAULT_PORT: Record<ProxyScheme, number> = {
  http: 80,
  https: 443,
  socks5: 1080,
  socks5h: 1080,
  socks4: 1080,
  socks4a: 1080,
};

/**
 * Parse a proxy URL. Returns null if the string is empty or malformed.
 * Exposed for tests.
 */
export function parseProxyUrl(raw: string, source: string, forced: boolean): ParsedProxy | null {
  if (!raw) return null;
  // Allow bare "host:port" — default to http
  const normalized = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `http://${raw}`;
  let url: URL;
  try {
    url = new URL(normalized);
  } catch {
    return null;
  }
  const scheme = url.protocol.replace(/:$/, "").toLowerCase() as ProxyScheme;
  if (!(scheme in SCHEME_DEFAULT_PORT)) return null;
  const host = url.hostname;
  if (!host) return null;
  const port = url.port ? Number(url.port) : SCHEME_DEFAULT_PORT[scheme];
  if (!Number.isFinite(port) || port <= 0 || port > 65535) return null;
  return {
    scheme,
    host,
    port,
    username: url.username ? decodeURIComponent(url.username) : undefined,
    password: url.password ? decodeURIComponent(url.password) : undefined,
    source,
    forced,
  };
}

/**
 * Resolve the active proxy from env vars. Returns null when no proxy is configured.
 */
export function resolveProxyFromEnv(env: NodeJS.ProcessEnv = process.env): ParsedProxy | null {
  const candidates: Array<{ name: string; forced: boolean }> = [
    { name: "PANOS_PROXY", forced: true },
    { name: "HTTPS_PROXY", forced: false },
    { name: "https_proxy", forced: false },
    { name: "HTTP_PROXY", forced: false },
    { name: "http_proxy", forced: false },
    { name: "ALL_PROXY", forced: false },
    { name: "all_proxy", forced: false },
  ];
  for (const { name, forced } of candidates) {
    const raw = env[name]?.trim();
    if (!raw) continue;
    const parsed = parseProxyUrl(raw, name, forced);
    if (!parsed) {
      // An explicit proxy that can't be used must not turn into a direct
      // connection. The value may hold a password, so it's not in the message.
      if (forced) throw new Error(`${name} is not a valid proxy URL. Use http, https, socks5, socks5h, socks4 or socks4a://[user:pass@]host:port.`);
      continue;
    }
    if (!forced && env.PANOS_IGNORE_AMBIENT_PROXY_AUTH === "1") {
      return { ...parsed, username: undefined, password: undefined };
    }
    return parsed;
  }
  return null;
}

/**
 * Return true if `host` matches an entry in NO_PROXY.
 * Supports exact match, suffix match, leading-dot suffix, and "*".
 * Exposed for tests.
 */
export function shouldBypassProxy(host: string, noProxyEnv: string | undefined): boolean {
  if (!noProxyEnv) return false;
  const target = host.toLowerCase();
  for (const rawEntry of noProxyEnv.split(",")) {
    const entry = rawEntry.trim().toLowerCase();
    if (!entry) continue;
    if (entry === "*") return true;
    if (entry === target) return true;
    const suffix = entry.startsWith(".") ? entry : `.${entry}`;
    if (target.endsWith(suffix)) return true;
  }
  return false;
}

const CONNECT_TIMEOUT_MS = 10_000;

/**
 * Open a TLS connection to the host of an https:// URL, through the configured
 * proxy if there is one. verifySSL controls certificate validation for the
 * target firewall.
 */
export async function connectTo(targetUrl: string, verifySSL = false, env: NodeJS.ProcessEnv = process.env): Promise<TLSSocket> {
  const url = new URL(targetUrl);
  const host = bareHost(url.hostname);
  const port = Number(url.port) || 443;

  let proxy = resolveProxyFromEnv(env);
  if (proxy && !proxy.forced && shouldBypassProxy(host, env.NO_PROXY ?? env.no_proxy)) proxy = null;

  let tunnel: Socket;
  if (!proxy) {
    tunnel = netConnect({ host, port });
    await ready(tunnel, "connect");
  } else if (proxy.scheme === "http" || proxy.scheme === "https") {
    const verifyProxySSL = !/^(0|false)$/i.test(env.PANOS_PROXY_VERIFY_SSL?.trim() ?? "");
    tunnel = await httpTunnel(proxy, host, port, verifyProxySSL);
  } else {
    tunnel = await socksTunnel(proxy, host, port);
  }

  const socket = tlsConnect({
    socket: tunnel,
    host,
    // SNI doesn't allow IP addresses; the certificate is then checked against host.
    servername: isIP(host) ? undefined : host,
    rejectUnauthorized: verifySSL,
    ALPNProtocols: ["http/1.1"],
  });
  tunnel.on("error", (err) => socket.destroy(err));
  try {
    await ready(socket, "secureConnect");
  } catch (err) {
    tunnel.destroy();
    throw err;
  }
  return socket;
}

/** URL.hostname keeps the brackets of an IPv6 address; sockets don't take them. */
function bareHost(hostname: string): string {
  return hostname.replace(/^\[(.*)\]$/, "$1");
}

/** Resolve when the socket is connected; destroy it and reject on error or timeout. */
function ready(socket: Socket, event: "connect" | "secureConnect"): Promise<void> {
  return new Promise((resolve, reject) => {
    // Stays attached, so a late error can't crash the server.
    socket.on("error", (err) => reject(readable(err)));
    socket.once("close", () => reject(new Error("Connection closed before it was established")));
    socket.setTimeout(CONNECT_TIMEOUT_MS, () => socket.destroy(new Error("Connection timed out")));
    socket.once(event, () => {
      socket.setTimeout(0);
      socket.removeAllListeners("timeout");
      resolve();
    });
  });
}

/** A host with several addresses fails with an AggregateError that has no message of its own. */
function readable(err: Error): Error {
  return err instanceof AggregateError && !err.message
    ? new Error(err.errors.map((e) => (e instanceof Error ? e.message : String(e))).join("; "))
    : err;
}

function httpTunnel(proxy: ParsedProxy, host: string, port: number, verifyProxySSL: boolean): Promise<Socket> {
  const authority = `${isIP(host) === 6 ? `[${host}]` : host}:${port}`;
  const headers: Record<string, string> = { host: authority };
  if (proxy.username) {
    const login = Buffer.from(`${proxy.username}:${proxy.password ?? ""}`).toString("base64");
    headers["proxy-authorization"] = `Basic ${login}`;
  }
  const proxyHost = bareHost(proxy.host);
  const options = { method: "CONNECT", host: proxyHost, port: proxy.port, path: authority, headers, agent: false as const };

  return new Promise((resolve, reject) => {
    const req = proxy.scheme === "https"
      ? httpsRequest({
          ...options,
          // Without this, Node checks the proxy's certificate against the Host
          // header, which names the firewall. Empty for an IP: then host is used.
          servername: isIP(proxyHost) ? "" : proxyHost,
          rejectUnauthorized: verifyProxySSL,
        })
      : httpRequest(options);
    req.setTimeout(CONNECT_TIMEOUT_MS, () => req.destroy(new Error("Proxy connection timed out")));
    req.on("error", (err) => reject(readable(err)));
    // Some proxies answer a refused CONNECT as an ordinary response.
    const refuse = (status?: number, text?: string) => {
      req.destroy();
      reject(new Error(`Proxy refused the connection: HTTP ${status} ${text ?? ""}`.trim()));
    };
    req.once("response", (res) => refuse(res.statusCode, res.statusMessage));
    req.once("connect", (res, socket, head) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        return refuse(res.statusCode, res.statusMessage);
      }
      socket.setTimeout(0);
      socket.removeAllListeners("timeout");
      if (head.length) socket.unshift(head);
      resolve(socket as Socket);
    });
    req.end();
  });
}

async function socksTunnel(proxy: ParsedProxy, host: string, port: number): Promise<Socket> {
  const { socket } = await SocksClient.createConnection({
    proxy: {
      host: bareHost(proxy.host),
      port: proxy.port,
      type: proxy.scheme.startsWith("socks5") ? 5 : 4,
      userId: proxy.username,
      password: proxy.password,
    },
    command: "connect",
    destination: { host, port },
    timeout: CONNECT_TIMEOUT_MS,
  });
  return socket;
}

/**
 * Human-readable description of the active proxy, for logs/diagnostics.
 * Masks credentials. Returns null when no proxy is active.
 */
export function describeProxy(env: NodeJS.ProcessEnv = process.env): string | null {
  const proxy = resolveProxyFromEnv(env);
  if (!proxy) return null;
  const creds = proxy.username || proxy.password ? "***@" : "";
  return `${proxy.scheme}://${creds}${proxy.host}:${proxy.port} (from ${proxy.source})`;
}

