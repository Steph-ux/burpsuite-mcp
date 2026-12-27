import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { BurpClient } from "../dist/utils/burp-client.js";

const servers = [];

function listen(server) {
  servers.push(server);
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve(server.address().port));
  });
}

afterEach(async () => {
  while (servers.length > 0) {
    const srv = servers.pop();
    await new Promise((resolve) => srv.close(() => resolve()));
  }
});

describe("BurpClient authentication & fallback modes", () => {
  it("connects without API key and sends no auth headers or path prefix", async () => {
    let seenUrl = "";
    let seenAuth;
    let seenToken;
    const srv = http.createServer((req, res) => {
      seenUrl = req.url;
      seenAuth = req.headers["authorization"];
      seenToken = req.headers["x-burp-api-token"];
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ edition: "Pro-NoKey", ok: true }));
    });
    const apiPort = await listen(srv);

    const client = new BurpClient({
      host: "127.0.0.1",
      port: 8080,
      apiPort,
      apiKey: "",
    });
    const res = await client.get("/v0.1/burp/version");
    assert.equal(res.edition, "Pro-NoKey");
    assert.equal(seenUrl, "/v0.1/burp/version");
    assert.equal(seenAuth, undefined);
    assert.equal(seenToken, undefined);
  });

  it("uses native Burp Pro URL-path API key mode and preserves headers via postRaw", async () => {
    const srv = http.createServer((req, res) => {
      if (!req.url.startsWith("/pro-key-123/v0.1/")) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "API key required in URL path" }));
        return;
      }
      if (req.method === "POST" && req.url === "/pro-key-123/v0.1/scan") {
        res.writeHead(201, {
          "Content-Type": "application/json",
          Location: "/pro-key-123/v0.1/scan/task-77",
        });
        res.end(JSON.stringify({ task_id: "task-77" }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ edition: "Professional", path: req.url }));
    });
    const apiPort = await listen(srv);

    const client = new BurpClient({
      host: "127.0.0.1",
      port: 8080,
      apiPort,
      apiKey: "pro-key-123",
      apiKeyMode: "auto",
    });

    const ver = await client.get("/v0.1/burp/version");
    assert.equal(ver.edition, "Professional");

    const scanRes = await client.postRaw("/v0.1/scan", { urls: ["https://example.com"] });
    assert.equal(scanRes.status, 201);
    assert.equal(scanRes.headers.location, "/pro-key-123/v0.1/scan/task-77");
  });

  it("auto-falls back from path mode to header mode on 404/401", async () => {
    let headerHits = 0;
    const srv = http.createServer((req, res) => {
      if (req.url.startsWith("/hdr-key-456/")) {
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Not found" }));
        return;
      }
      if (req.headers["x-burp-api-token"] !== "hdr-key-456") {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Missing header" }));
        return;
      }
      headerHits++;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, mode: "header" }));
    });
    const apiPort = await listen(srv);

    const client = new BurpClient({
      host: "127.0.0.1",
      port: 8080,
      apiPort,
      apiKey: "hdr-key-456",
      apiKeyMode: "auto",
    });

    const r1 = await client.get("/v0.1/burp/version");
    const r2 = await client.get("/v0.1/extensions");
    assert.equal(r1.mode, "header");
    assert.equal(r2.mode, "header");
    assert.equal(headerHits, 2);
  });

  it("handles withRestFallback in auto vs pro mode and Community Bridge 404", async () => {
    // Closed port
    const probe = http.createServer();
    const closedPort = await listen(probe);
    await new Promise((r) => probe.close(r));
    servers.pop();

    const autoClient = new BurpClient({
      host: "127.0.0.1",
      port: 8080,
      apiPort: closedPort,
      apiKey: "",
      edition: "auto",
    });

    const fallbackResult = await autoClient.withRestFallback(
      () => autoClient.get("/v0.1/burp/version"),
      () => ({ mode: "community-local" })
    );
    assert.equal(fallbackResult.mode, "community-local");

    const proClient = new BurpClient({
      host: "127.0.0.1",
      port: 8080,
      apiPort: closedPort,
      apiKey: "",
      edition: "pro",
    });

    await assert.rejects(
      proClient.withRestFallback(
        () => proClient.get("/v0.1/burp/version"),
        () => ({ mode: "should-not-run" })
      ),
      /BurpClient/
    );

    // Community Bridge 404 unsupported endpoint triggers fallback
    const bridgeSrv = http.createServer((req, res) => {
      if (req.url === "/v0.1/" || req.url === "/v0.1/burp/version") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ bridge: true }));
        return;
      }
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Endpoint not supported by Community Bridge" }));
    });
    const bridgePort = await listen(bridgeSrv);

    const bridgeClient = new BurpClient({
      host: "127.0.0.1",
      port: 8080,
      apiPort: bridgePort,
      apiKey: "",
      edition: "auto",
    });

    const bridgeFallback = await bridgeClient.withRestFallback(
      () => bridgeClient.get("/v0.1/issue-definitions"),
      () => ({ mode: "community-bridge-passive" })
    );
    assert.equal(bridgeFallback.mode, "community-bridge-passive");
  });

  it("auto-starts via readyCmd and deduplicates concurrent ensureReady calls", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "burp-mcp-ready-test-"));
    const countFile = path.join(tmpDir, "count.txt");
    const mockScript = path.join(tmpDir, "mock-ready.sh");
    const srv = http.createServer((req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ edition: "Burp Suite Professional", bridge: true, bridge_type: "montoya" }));
    });
    const apiPort = await listen(srv);

    const probe = http.createServer();
    const closedPort = await listen(probe);
    await new Promise((r) => probe.close(r));
    servers.pop();

    fs.writeFileSync(
      mockScript,
      `#!/usr/bin/env bash
c=0
if [ -f "${countFile}" ]; then c=$(cat "${countFile}"); fi
echo $((c+1)) > "${countFile}"
sleep 0.1
echo '{"ok":true,"action":"launched","proxy_ready":true,"bridge_ready":true,"bridge_type":"montoya","pro":true}'
`,
      { mode: 0o755 }
    );

    try {
      const client = new BurpClient({
        host: "127.0.0.1",
        port: 8080,
        apiPort,
        apiKey: "",
        edition: "pro",
        autoStart: true,
        readyCmd: mockScript,
        startTimeoutMs: 10_000,
      });

      const [r1, r2] = await Promise.all([
        client.ensureReady({ timeoutMs: 10_000 }),
        client.ensureReady({ timeoutMs: 10_000 }),
      ]);
      assert.equal(r1.ok, true);
      assert.equal(r2.ok, true);
      assert.equal(fs.readFileSync(countFile, "utf8").trim(), "1");

      const version = await client.withRestFallback(
        () => client.get("/v0.1/burp/version"),
        () => ({ fallback: true })
      );
      assert.equal(version.bridge_type, "montoya");

      // Failed auto-start throws explicit error in strict pro mode
      const failScript = path.join(tmpDir, "fail-ready.sh");
      fs.writeFileSync(
        failScript,
        `#!/usr/bin/env bash
echo '{"ok":false,"action":"blocked_by_wizard","error":"stuck wizard"}'
exit 2
`,
        { mode: 0o755 }
      );
      const failingClient = new BurpClient({
        host: "127.0.0.1",
        port: 8080,
        apiPort: closedPort,
        apiKey: "",
        edition: "pro",
        autoStart: true,
        readyCmd: failScript,
        startTimeoutMs: 5_000,
      });
      await assert.rejects(
        failingClient.withRestFallback(
          () => failingClient.get("/v0.1/burp/version"),
          () => ({ fallback: true })
        ),
        /stuck wizard/
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
