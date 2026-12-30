import { execFileSync } from "child_process";
import { mkdtempSync, readFileSync, rmSync } from "fs";
import { createServer as createHttp, type Server as HttpServer } from "http";
import { createServer as createHttps } from "https";
import { connect as netConnect, createServer as createNet, type AddressInfo, type Server, type Socket } from "net";
import { tmpdir } from "os";
import { join } from "path";
import { createServer as createTls, getCACertificates, setDefaultCACertificates } from "tls";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { connectTo } from "../../src/api/proxy.js";

// Real sockets: a TLS "firewall" that greets, and an HTTP, an HTTPS and a SOCKS5
// proxy in front of it, all on localhost with a throwaway self-signed certificate.
let dir: string;
const servers: Server[] = [];
const port: Record<string, number> = {};
let seen: { proxy: string; target: string; login?: string }[] = [];
let refuse = false;

async function listen(name: string, server: Server) {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  servers.push(server);
  port[name] = (server.address() as AddressInfo).port;
}

function pipe(a: Socket, b: Socket) {
  a.on("error", () => b.destroy());
  b.on("error", () => a.destroy());
  a.pipe(b).pipe(a);
}

function connectProxy(proxy: string, server: HttpServer) {
  server.on("connect", (req, client: Socket) => {
    seen.push({ proxy, target: req.url!, login: req.headers["proxy-authorization"] });
    if (refuse) return void client.end("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
    const upstream = netConnect(port.fw, "127.0.0.1", () => {
      client.write("HTTP/1.1 200 OK\r\n\r\n");
      pipe(client, upstream);
    });
  });
  return server;
}

const socksProxy = () =>
  createNet((client) => {
    client.once("data", () => {
      client.write(Buffer.from([5, 0]));
      client.once("data", (req: Buffer) => {
        const length = req[4];
        seen.push({ proxy: "socks", target: `${req.subarray(5, 5 + length)}:${req.readUInt16BE(5 + length)}` });
        const upstream = netConnect(port.fw, "127.0.0.1", () => {
          client.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]));
          pipe(client, upstream);
        });
      });
    });
  });

async function greeting(env: NodeJS.ProcessEnv, verifySSL = false) {
  const socket = await connectTo(`https://localhost:${port.fw}/api/`, verifySSL, env);
  try {
    return await new Promise<string>((resolve, reject) => {
      socket.once("data", (data) => resolve(data.toString()));
      socket.once("error", reject);
    });
  } finally {
    socket.destroy();
  }
}

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "panos-mcp-"));
  const [keyFile, certFile] = [join(dir, "key.pem"), join(dir, "cert.pem")];
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout", keyFile, "-out", certFile], { stdio: "ignore" });
  const tls = { key: readFileSync(keyFile), cert: readFileSync(certFile) };
  await listen("fw", createTls(tls, (socket) => {
    socket.on("error", () => {});
    socket.write("hello");
  }));
  await listen("http", connectProxy("http", createHttp()));
  await listen("https", connectProxy("https", createHttps(tls)));
  await listen("socks", socksProxy());
});

afterAll(() => {
  for (const server of servers) server.close();
  rmSync(dir, { recursive: true, force: true });
});

beforeEach(() => {
  seen = [];
  refuse = false;
});

describe("connectTo", () => {
  const target = () => `localhost:${port.fw}`;
  const login = `Basic ${Buffer.from("user:p@ss").toString("base64")}`;

  it("connects directly and checks the certificate only when asked to", async () => {
    expect(await greeting({})).toBe("hello");
    await expect(greeting({}, true)).rejects.toThrow(/self-signed certificate/);
  });

  it("sends the login to an http:// proxy", async () => {
    expect(await greeting({ PANOS_PROXY: `http://user:p%40ss@127.0.0.1:${port.http}` })).toBe("hello");
    expect(seen).toEqual([{ proxy: "http", target: target(), login }]);
  });

  it("checks the firewall's certificate through a proxy too", async () => {
    await expect(greeting({ PANOS_PROXY: `http://127.0.0.1:${port.http}` }, true)).rejects.toThrow(/self-signed certificate/);
  });

  it("checks the certificate of an https:// proxy before sending the login", async () => {
    const PANOS_PROXY = `https://user:p%40ss@localhost:${port.https}`;
    await expect(greeting({ PANOS_PROXY })).rejects.toThrow(/self-signed certificate/);
    expect(seen).toEqual([]);
    expect(await greeting({ PANOS_PROXY, PANOS_PROXY_VERIFY_SSL: "0" })).toBe("hello");
    expect(seen).toEqual([{ proxy: "https", target: target(), login }]);
  });

  it("checks the https:// proxy's certificate against the proxy's name, not the firewall's", async () => {
    const trusted = getCACertificates("default");
    setDefaultCACertificates([...trusted, readFileSync(join(dir, "cert.pem"), "utf8")]);
    try {
      // The certificate is for "localhost".
      const socket = await connectTo("https://fw.example.test/", false, { PANOS_PROXY: `https://localhost:${port.https}` });
      socket.destroy();
      expect(seen).toEqual([{ proxy: "https", target: "fw.example.test:443" }]);
      seen = [];
      await expect(greeting({ PANOS_PROXY: `https://user:secret@127.0.0.1:${port.https}` })).rejects.toThrow(/does not match certificate/);
      expect(seen).toEqual([]);
    } finally {
      setDefaultCACertificates(trusted);
    }
  });

  it("lets a SOCKS5 proxy resolve the host name", async () => {
    expect(await greeting({ PANOS_PROXY: `socks5h://127.0.0.1:${port.socks}` })).toBe("hello");
    expect(seen).toEqual([{ proxy: "socks", target: target() }]);
  });

  it("goes around the proxy for a NO_PROXY host, but not when PANOS_PROXY is set", async () => {
    const proxy = `http://127.0.0.1:${port.http}`;
    expect(await greeting({ HTTPS_PROXY: proxy, NO_PROXY: "localhost" })).toBe("hello");
    expect(seen).toEqual([]);
    expect(await greeting({ PANOS_PROXY: proxy, NO_PROXY: "localhost" })).toBe("hello");
    expect(seen).toHaveLength(1);
  });

  it("reports a refusal by the proxy", async () => {
    refuse = true;
    await expect(greeting({ PANOS_PROXY: `http://127.0.0.1:${port.http}` })).rejects.toThrow("Proxy refused the connection: HTTP 407 Proxy Authentication Required");
  });

  it("explains a failed connection to a host with several addresses", async () => {
    await expect(connectTo("https://localhost:1/", false, {})).rejects.toThrow(/ECONNREFUSED/);
  });
});
