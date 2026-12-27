import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { BurpClient } from "../dist/utils/burp-client.js";
import { POWER_TOOLS } from "../dist/modules/power.js";

const power = Object.fromEntries(POWER_TOOLS.map((t) => [t.name, t.handler]));
const servers = [];

function listen(server) {
  servers.push(server);
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
}

afterEach(async () => {
  while (servers.length > 0) {
    const s = servers.pop();
    await new Promise((r) => s.close(() => r()));
  }
});

describe("Montoya power features module (14 tools)", () => {
  it("exports 14 unique tools with object schemas", () => {
    assert.equal(POWER_TOOLS.length, 14);
    assert.equal(new Set(POWER_TOOLS.map((t) => t.name)).size, 14);
    for (const t of POWER_TOOLS) {
      assert.equal(t.inputSchema.type, "object");
    }
  });

  it("returns montoya-bridge-required notice when REST/bridge is offline", async () => {
    const probe = http.createServer();
    const closedPort = await listen(probe);
    await new Promise((r) => probe.close(r));
    servers.pop();

    const offline = new BurpClient({
      host: "127.0.0.1",
      port: 8080,
      apiPort: closedPort,
      apiKey: "",
      edition: "auto",
    });

    const res = await power.cookies_list({}, offline);
    assert.equal(res.supported, false);
    assert.equal(res.mode, "montoya-bridge-required");
  });

  it("routes all 4 feature blocks to Montoya bridge REST endpoints", async () => {
    const seen = [];
    const srv = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const raw = Buffer.concat(chunks).toString("utf8");
      const u = new URL(req.url, "http://127.0.0.1");
      seen.push({ method: req.method, path: u.pathname, body: raw ? JSON.parse(raw) : null });

      res.writeHead(200, { "Content-Type": "application/json" });
      if (u.pathname === "/v0.1/" || u.pathname === "/v0.1/burp/version") {
        res.end(JSON.stringify({ bridge: true, bridge_type: "montoya", pro: true }));
        return;
      }
      if (u.pathname === "/v0.1/http/send") {
        res.end(JSON.stringify({ sent_via: "montoya-http", http_mode: "HTTP_2", response: { statusCode: 200 } }));
        return;
      }
      if (u.pathname === "/v0.1/http/engine/send") {
        res.end(JSON.stringify({ engine: "montoya-request-execution-engine", stats: { requested: 2, completed: 2, failed: 0 } }));
        return;
      }
      if (u.pathname === "/v0.1/http/cookies" && req.method === "GET") {
        res.end(JSON.stringify({ count: 1, cookies: [{ name: "sid", value: "abc", domain: "example.com" }] }));
        return;
      }
      if (u.pathname === "/v0.1/http/cookies" && req.method === "POST") {
        res.end(JSON.stringify({ updated: true, name: "tok" }));
        return;
      }
      if (u.pathname === "/v0.1/target/sitemap") {
        res.end(JSON.stringify({ added: true, url: "https://example.com/" }));
        return;
      }
      if (u.pathname === "/v0.1/scanner/issues") {
        res.end(JSON.stringify({ added: true, name: "Custom Finding" }));
        return;
      }
      if (u.pathname === "/v0.1/proxy/history/5/annotations") {
        res.end(JSON.stringify({ updated: true, id: 5, highlight: "RED" }));
        return;
      }
      if (u.pathname === "/v0.1/websockets/connect") {
        res.end(JSON.stringify({ connected: true, session_id: "ws-1" }));
        return;
      }
      if (u.pathname === "/v0.1/websockets/ws-1/send") {
        res.end(JSON.stringify({ sent: true, type: "text" }));
        return;
      }
      if (u.pathname === "/v0.1/websockets/ws-1/messages") {
        res.end(JSON.stringify({ session_id: "ws-1", open: true, messages: [{ seq: 1, payload: "hi" }] }));
        return;
      }
      if (u.pathname === "/v0.1/websockets" && req.method === "GET") {
        res.end(JSON.stringify({ count: 1, sessions: [{ session_id: "ws-1" }] }));
        return;
      }
      if (u.pathname === "/v0.1/websockets/ws-1" && req.method === "DELETE") {
        res.end(JSON.stringify({ closed: true, session_id: "ws-1" }));
        return;
      }
      if (u.pathname === "/v0.1/scanner/report") {
        res.end(JSON.stringify({ generated: true, format: "html", bytes_written: 1234 }));
        return;
      }
      if (u.pathname === "/v0.1/burp/user_options") {
        res.end(JSON.stringify(req.method === "PUT" ? { updated: true } : { user_options: {} }));
        return;
      }
      if (u.pathname === "/v0.1/burp/shutdown") {
        res.end(JSON.stringify({ shutting_down: true, prompt_user: false }));
        return;
      }
      res.writeHead(404);
      res.end(JSON.stringify({ error: "not found" }));
    });
    const apiPort = await listen(srv);
    const client = new BurpClient({ host: "127.0.0.1", port: 8080, apiPort, apiKey: "", edition: "pro" });

    assert.equal((await power.http_send_native({ url: "https://example.com/", http_mode: "HTTP_2" }, client)).http_mode, "HTTP_2");
    assert.equal((await power.http_engine_batch({ requests: [{ url: "https://example.com/1" }, { url: "https://example.com/2" }] }, client)).stats.completed, 2);
    assert.equal((await power.cookies_list({ domain: "example.com" }, client)).count, 1);
    assert.equal((await power.cookies_set({ name: "tok", value: "xyz", domain: "example.com" }, client)).updated, true);
    assert.equal((await power.sitemap_add_item({ url: "https://example.com/" }, client)).added, true);
    assert.equal((await power.scanner_add_issue({ name: "Custom Finding", base_url: "https://example.com/" }, client)).added, true);
    assert.equal((await power.proxy_annotate_item({ id: 5, notes: "interesting", highlight: "RED" }, client)).highlight, "RED");
    assert.equal((await power.ws_connect({ url: "https://example.com/ws" }, client)).session_id, "ws-1");
    assert.equal((await power.ws_send({ session_id: "ws-1", text: "ping" }, client)).sent, true);
    assert.equal((await power.ws_get_messages({ session_id: "ws-1", since: 0, limit: 10 }, client)).messages.length, 1);
    assert.equal((await power.ws_manage({ action: "list" }, client)).count, 1);
    assert.equal((await power.ws_manage({ action: "close", session_id: "ws-1" }, client)).closed, true);
    assert.equal((await power.scanner_generate_report({ output_path: "/tmp/out.html", format: "html" }, client)).generated, true);
    assert.equal((await power.burp_user_options({}, client)).mode, "burp-montoya-bridge");
    assert.equal((await power.burp_user_options({ config: { user_options: {} } }, client)).updated, true);
    assert.equal((await power.burp_shutdown({ prompt_user: false }, client)).shutting_down, true);

    await assert.rejects(() => power.http_engine_batch({ requests: [] }, client), /non-empty array/);
    await assert.rejects(() => power.proxy_annotate_item({ id: 0, notes: "bad" }, client), /id/);
    await assert.rejects(() => power.ws_manage({ action: "close" }, client), /session_id/);
  });
});
