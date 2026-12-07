import { it } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { once } from "node:events";
import { DECODER_TOOLS } from "../dist/modules/decoder.js";
import { INTRUDER_TOOLS } from "../dist/modules/intruder.js";
import { BurpClient } from "../dist/utils/burp-client.js";

// Contract tests verifying decoder and intruder edge cases.
const decoder = Object.fromEntries(DECODER_TOOLS.map(t => [t.name, t.handler]));
const intruder = Object.fromEntries(INTRUDER_TOOLS.map(t => [t.name, t.handler]));

for (const format of [
  "base64", "base64url", "url", "url_all", "html", "hex",
  "unicode_escape", "gzip_base64",
]) {
  it(`deep: ${format} preserves non-BMP Unicode and NUL`, async () => {
    const input = "été 漢字 \u{1f52c}\0<&";
    const encoded = await decoder.decoder_encode({ input, format });
    const decoded = await decoder.decoder_decode({ input: encoded.output, format });
    assert.equal(decoded.output, input);
  });
}

it("deep: HTML hexadecimal entities accept uppercase X", async () => {
  const decoded = await decoder.decoder_decode({ input: "&#X1F52C;", format: "html" });
  assert.equal(decoded.output, "\u{1f52c}");
});

it("deep: empty strings roundtrip through every encoding", async () => {
  for (const format of ["base64", "base64url", "url", "url_all", "html",
    "hex", "unicode_escape", "gzip_base64"]) {
    const enc = await decoder.decoder_encode({ input: "", format });
    const dec = await decoder.decoder_decode({ input: enc.output, format });
    assert.equal(dec.output, "");
  }
});

it("deep: hash known-answer vectors include the empty input", async () => {
  const expected = {
    md5: "d41d8cd98f00b204e9800998ecf8427e",
    sha1: "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    sha512: "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" +
      "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
  };
  for (const [algorithm, digest] of Object.entries(expected)) {
    const result = await decoder.decoder_hash({ input: "", algorithm });
    assert.equal(result.digest_hex, digest);
  }
});

it("deep: invalid hex, URL and gzip fail explicitly", async () => {
  for (const [format, input] of [["hex", "zz"], ["url", "%ZZ"], ["gzip_base64", "eA=="]]) {
    await assert.rejects(decoder.decoder_decode({ input, format }));
  }
});

async function fixture(t) {
  const requests = [];
  const proxy = http.createServer((req, res) => {
    requests.push(req.url);
    res.writeHead(200, { "Content-Type": "application/json", Connection: "close" });
    res.end(JSON.stringify({ url: req.url }));
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.after(() => new Promise(resolve => {
    proxy.close(resolve);
    proxy.closeAllConnections();
  }));
  const client = new BurpClient({
    host: "127.0.0.1", port: proxy.address().port, apiPort: 1,
    apiKey: "", edition: "community", apiKeyMode: "auto",
  });
  const params = {
    host: "127.0.0.1", port: 18743, use_https: false,
    request_template: "GET /echo?a=§originalA§&b=§originalB§ HTTP/1.1\r\n\r\n",
    attack_type: "sniper", payload_sets: [["probe"]],
    max_concurrent: 1, request_timeout_ms: 1000,
  };
  return { client, params, requests };
}

async function finished(id) {
  // Await event-loop progress, with an explicit deadline rather than fixed sleeps.
  const deadline = Date.now() + 3000;
  while (Date.now() < deadline) {
    const status = await intruder.intruder_get_attack_status({ attack_id: id });
    if (!["pending", "running"].includes(status.status)) return status;
    await new Promise(resolve => setImmediate(resolve));
  }
  throw new Error(`Attack ${id} did not finish within 3 seconds`);
}

for (const [attack_type, sets, count] of [
  ["sniper", [["1", "2"]], 4],
  ["battering_ram", [["1", "2"]], 2],
  ["pitchfork", [["1", "2"], ["x", "y"]], 2],
  ["cluster_bomb", [["1", "2"], ["x", "y"]], 4],
]) {
  it(`deep: ${attack_type} emits the expected request count`, async t => {
    const f = await fixture(t);
    const a = await intruder.intruder_start_attack({
      ...f.params, attack_type, payload_sets: sets,
    }, f.client);
    t.after(() => intruder.intruder_clear_attack({ attack_id: a.attack_id }));
    const status = await finished(a.attack_id);
    assert.equal(status.status, "finished");
    assert.equal(status.completed_requests, count);
    assert.equal(f.requests.length, count);
    const results = await intruder.intruder_get_results({ attack_id: a.attack_id });
    assert.ok(results.results.every(r => r.status_code === 200));
  });
}

it("deep: Sniper preserves the unmodified insertion-point value", async t => {
  const f = await fixture(t);
  const a = await intruder.intruder_start_attack(f.params, f.client);
  t.after(() => intruder.intruder_clear_attack({ attack_id: a.attack_id }));
  await finished(a.attack_id);
  assert.deepEqual(f.requests, [
    "http://127.0.0.1:18743/echo?a=probe&b=originalB",
    "http://127.0.0.1:18743/echo?a=originalA&b=probe",
  ]);
});

for (const max_concurrent of [0, -1, 0.5]) {
  it(`deep: Intruder rejects invalid concurrency ${max_concurrent}`, async t => {
    const f = await fixture(t);
    let started;
    t.after(async () => {
      if (started) await intruder.intruder_clear_attack({ attack_id: started.attack_id });
    });
    await assert.rejects(async () => {
      started = await intruder.intruder_start_attack({
        ...f.params, max_concurrent,
      }, f.client);
    }, /concurr|positive|integer|invalid/i);
  });
}

it("deep: Intruder rejects a request without insertion points", async t => {
  const f = await fixture(t);
  let started;
  t.after(async () => {
    if (started) await intruder.intruder_clear_attack({ attack_id: started.attack_id });
  });
  await assert.rejects(async () => {
    started = await intruder.intruder_start_attack({
      ...f.params, request_template: "GET / HTTP/1.1\r\n\r\n",
    }, f.client);
  }, /marker|position|insertion|invalid/i);
});

it("deep: Intruder handles sequential proxy requests when proxy drops sockets after response", async t => {
  const net = await import("node:net");
  let hits = 0;
  const droppingProxy = net.createServer((socket) => {
    socket.on("data", () => {
      hits++;
      // Simulate Burp forwarding a keep-alive HTTP/1.1 response (no Connection: close)
      // and closing its proxy-side client socket immediately afterward.
      socket.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
      socket.end();
    });
  });
  droppingProxy.listen(0, "127.0.0.1");
  await once(droppingProxy, "listening");
  t.after(() => new Promise((resolve) => droppingProxy.close(resolve)));

  const client = new BurpClient({
    host: "127.0.0.1", port: droppingProxy.address().port, apiPort: 1,
    apiKey: "", edition: "community", apiKeyMode: "auto",
  });
  const a = await intruder.intruder_start_attack({
    host: "127.0.0.1", port: 80, use_https: false,
    request_template: "GET /item?id=§1§ HTTP/1.1\r\n\r\n",
    attack_type: "sniper",
    payload_sets: [["1", "2", "3", "4"]],
    max_concurrent: 1,
    request_timeout_ms: 1000,
  }, client);
  t.after(() => intruder.intruder_clear_attack({ attack_id: a.attack_id }));

  const st = await finished(a.attack_id);
  assert.equal(st.status, "finished");
  assert.equal(hits, 4);
  const res = await intruder.intruder_get_results({ attack_id: a.attack_id });
  assert.equal(res.results.filter((r) => r.status_code === 200).length, 4);
  assert.equal(res.results.filter((r) => r.error).length, 0);
});

it("deep: Intruder rejects empty payload_sets and invalid host/port instead of 0/0 or silent fallback", async t => {
  const f = await fixture(t);
  const badCases = [
    { payload_sets: [], rx: /payload_sets/i },
    { payload_sets: [[]], rx: /payload_sets/i },
    { attack_type: "pitchfork", payload_sets: [["a"], []], rx: /payload_sets/i },
    { host: 123, rx: /host/i },
    { host: "", rx: /host/i },
    { port: "x", rx: /port/i },
    { port: 0, rx: /port/i },
    { port: 70000, rx: /port/i },
    { use_https: "yes", rx: /use_https/i },
  ];
  for (const overrides of badCases) {
    let started;
    t.after(async () => {
      if (started) await intruder.intruder_clear_attack({ attack_id: started.attack_id });
    });
    await assert.rejects(async () => {
      started = await intruder.intruder_start_attack({
        ...f.params,
        ...overrides,
      }, f.client);
    }, overrides.rx);
  }
});

it("deep: Pro/Proxy/Sitemap/Extensions reject invalid inputs and verify scope counts", async t => {
  const { PRO_TOOLS } = await import("../dist/modules/pro.js");
  const { PROXY_TOOLS } = await import("../dist/modules/proxy.js");
  const { SITEMAP_TOOLS } = await import("../dist/modules/sitemap.js");
  const { EXTENSIONS_TOOLS } = await import("../dist/modules/extensions.js");
  const { REPEATER_TOOLS } = await import("../dist/modules/repeater.js");

  const pro = Object.fromEntries(PRO_TOOLS.map((x) => [x.name, x.handler]));
  const proxy = Object.fromEntries(PROXY_TOOLS.map((x) => [x.name, x.handler]));
  const sitemap = Object.fromEntries(SITEMAP_TOOLS.map((x) => [x.name, x.handler]));
  const ext = Object.fromEntries(EXTENSIONS_TOOLS.map((x) => [x.name, x.handler]));
  const repeater = Object.fromEntries(REPEATER_TOOLS.map((x) => [x.name, x.handler]));

  const closedClient = new BurpClient({
    host: "127.0.0.1", port: 8080, apiPort: 1,
    apiKey: "", edition: "pro", apiKeyMode: "auto",
  });

  await assert.rejects(() => pro.burp_send_to_intruder({ host: 123, port: "x", request_template: "GET / HTTP/1.1\r\n\r\n" }, closedClient), /host/i);
  await assert.rejects(() => pro.burp_send_to_intruder({ host: "127.0.0.1", port: "x", request_template: "GET / HTTP/1.1\r\n\r\n" }, closedClient), /port/i);
  await assert.rejects(() => pro.burp_send_to_intruder({ host: "127.0.0.1", port: 1 }, closedClient), /request content/i);
  await assert.rejects(() => proxy.set_proxy_intercept({ enabled: "yes" }, closedClient), /boolean/i);
  await assert.rejects(() => proxy.add_proxy_match_replace_rule({
    match_type: "bogus", match_condition: "a", replace_string: "b", enabled: true,
  }, closedClient), /match_type/i);
  await assert.rejects(() => proxy.add_proxy_match_replace_rule({
    match_type: "request_header", match_condition: "", replace_string: "b", enabled: true,
  }, closedClient), /match_condition/i);
  await assert.rejects(() => proxy.add_proxy_match_replace_rule({
    match_type: "request_header", match_condition: "[unclosed", replace_string: "b", enabled: true, is_regex: true,
  }, closedClient), /regular expression/i);
  await assert.rejects(() => ext.burp_update_configuration({ config: {} }, closedClient), /non-empty/i);
  await assert.rejects(() => pro.organizer_list_items({ limit: "abc" }, closedClient), /limit/i);
  await assert.rejects(() => pro.proxy_get_websockets({ limit: 0 }, closedClient), /limit/i);
  await assert.rejects(() => proxy.get_proxy_history({ limit: -1 }, closedClient), /limit/i);
  await assert.rejects(() => repeater.repeater_get_history({ limit: "abc" }), /limit/i);
  await assert.rejects(() => sitemap.sitemap_get_requests_for_host({ host: "a.local", limit: 1.5 }, closedClient), /limit/i);
  await assert.rejects(() => sitemap.scope_set({ included: "not-an-array", excluded: [] }, closedClient), /arrays/i);

  // Verify scope_set and scope_add_url against stateful REST scope server
  const scopeState = { include: [{ prefix: "http://old.local/", url: "http://old.local/", enabled: true }], exclude: [] };
  const mockRest = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {};
    if (req.url === "/v0.1/target/scope" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ...scopeState, included_count: scopeState.include.length, excluded_count: scopeState.exclude.length }));
      return;
    }
    if (req.url === "/v0.1/target/scope" && req.method === "PUT") {
      scopeState.include = body.include ?? [];
      scopeState.exclude = body.exclude ?? [];
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ updated: true, ...scopeState, included_count: scopeState.include.length, excluded_count: scopeState.exclude.length }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  mockRest.listen(0, "127.0.0.1");
  await once(mockRest, "listening");
  t.after(() => new Promise((r) => mockRest.close(r)));
  const restClient = new BurpClient({
    host: "127.0.0.1", port: 8080, apiPort: mockRest.address().port,
    apiKey: "", edition: "pro", apiKeyMode: "auto",
  });

  const addRes = await sitemap.scope_add_url({ url: "http://added.local/" }, restClient);
  assert.equal(addRes.included_count, 2); // preserved old.local and merged added.local
  const resetRes = await sitemap.scope_set({ included: [], excluded: [] }, restClient);
  assert.equal(resetRes.included_count, 0);
  assert.equal(resetRes.excluded_count, 0);
  assert.equal(scopeState.include.length, 0);
});

it("deep: covers D1-D13 regressions (report format, start_scan/passive validation, decoder, bambda, collab, dead-port proxy error, spider task_id)", async t => {
  const { REPORT_TOOLS } = await import("../dist/modules/report.js");
  const { SCANNER_TOOLS } = await import("../dist/modules/scanner.js");
  const { PRO_TOOLS } = await import("../dist/modules/pro.js");
  const { SPIDER_TOOLS } = await import("../dist/modules/spider.js");
  const { REPEATER_TOOLS } = await import("../dist/modules/repeater.js");

  const report = Object.fromEntries(REPORT_TOOLS.map((x) => [x.name, x.handler]));
  const scanner = Object.fromEntries(SCANNER_TOOLS.map((x) => [x.name, x.handler]));
  const pro = Object.fromEntries(PRO_TOOLS.map((x) => [x.name, x.handler]));
  const spider = Object.fromEntries(SPIDER_TOOLS.map((x) => [x.name, x.handler]));
  const rep = Object.fromEntries(REPEATER_TOOLS.map((x) => [x.name, x.handler]));

  // D9: decoder strictness (rot13 + non-base64)
  await assert.rejects(() => decoder.decoder_encode({ input: "abc", format: "rot13" }), /Unsupported encode format/i);
  await assert.rejects(() => decoder.decoder_decode({ input: "!!!!not base64!!!!", format: "base64" }), /Invalid base64/i);
  await assert.rejects(() => decoder.decoder_hash({ input: "abc", algorithm: "crc32" }), /Unsupported hash/i);

  // D2: report_export rejects unknown formats
  const closedClient = new BurpClient({
    host: "127.0.0.1", port: 8080, apiPort: 1,
    apiKey: "", edition: "pro", apiKeyMode: "auto",
  });
  await assert.rejects(() => report.report_export({ format: "pdf" }, closedClient), /Unsupported report format/i);

  // D4: start_scan cleanly rejects non-arrays instead of leaking TypeError
  await assert.rejects(() => scanner.start_scan({ urls: 42 }, closedClient), /Invalid urls/i);
  await assert.rejects(() => scanner.start_scan({ urls: ["http://127.0.0.1/"], scope_included: "http://127.0.0.1/" }, closedClient), /Invalid scope_included/i);
  await assert.rejects(() => scanner.start_scan({}, closedClient), /at least one/i);

  // D6: start_passive_scan rejects empty request/response without falling through to /v0.1/proxy/history 404
  await assert.rejects(() => scanner.start_passive_scan({ url: "http://127.0.0.1/", request: "", response: "HTTP/1.1 200 OK\r\n\r\n" }, closedClient), /Invalid request/i);
  await assert.rejects(() => scanner.start_passive_scan({ url: "http://127.0.0.1/", request: "GET / HTTP/1.1\r\n\r\n", response: "" }, closedClient), /Invalid response/i);

  // D13: collaborator_generate_payload rejects empty custom_data ""
  await assert.rejects(() => pro.collaborator_generate_payload({ custom_data: "" }, closedClient), /1-16 ASCII alphanumeric/i);

  // D7: Burp Proxy synthetic HTML 200 error page detected on both Intruder and Repeater
  const burpErrHtml =
    '<html><head><title>Burp Suite</title></head><body><div class="title"><h1>Burp Suite</h1></div>' +
    '<h1>Error</h1><p>Failed&#32;to&#32;connect&#32;to&#32;127&#46;0&#46;0&#46;1&#58;1</p></body></html>';
  const errProxy = http.createServer((_req, res) => {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-control": "no-cache, no-store",
      "X-Frame-Options": "DENY",
      Connection: "close",
    });
    res.end(burpErrHtml);
  });
  errProxy.listen(0, "127.0.0.1");
  await once(errProxy, "listening");
  t.after(() => new Promise((r) => errProxy.close(r)));
  const proxyClient = new BurpClient({
    host: "127.0.0.1", port: errProxy.address().port, apiPort: 1,
    apiKey: "", edition: "community", apiKeyMode: "auto",
  });

  const repRes = await rep.repeater_send_request({
    host: "127.0.0.1", port: 1, use_https: false,
    method: "GET", path: "/", headers: {}, use_burp_proxy: true,
  }, proxyClient);
  assert.equal(repRes.via_proxy, true);
  assert.equal(repRes.proxy_error, true);
  assert.equal(repRes.status, 0);
  assert.match(repRes.error, /Failed to connect to 127\.0\.0\.1:1/);

  const intrAtk = await intruder.intruder_start_attack({
    host: "127.0.0.1", port: 1, use_https: false,
    request_template: "GET /?x=§1§ HTTP/1.1\r\n\r\n",
    attack_type: "sniper", payload_sets: [["a"]],
    max_concurrent: 1, request_timeout_ms: 1000,
  }, proxyClient);
  t.after(() => intruder.intruder_clear_attack({ attack_id: intrAtk.attack_id }));
  const intrSt = await finished(intrAtk.attack_id);
  assert.equal(intrSt.failed_requests, 1);
  assert.equal(intrSt.successful_requests, 0);
  const intrRes = await intruder.intruder_get_results({ attack_id: intrAtk.attack_id });
  assert.equal(intrRes.results[0].status_code, 0);
  assert.equal(intrRes.results[0].proxy_error, true);
  assert.equal(intrRes.results[0].via_proxy, true);
  assert.match(intrRes.results[0].error, /Failed to connect/);

  // D1, D3, D5, D6, D8, D10 against mock Pro REST server
  let lastScanBody = null;
  let lastBambdaBody = null;
  const proMock = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks).toString();
    const body = raw ? JSON.parse(raw) : {};
    const u = new URL(req.url, "http://127.0.0.1");
    if (u.pathname === "/v0.1/scan" && req.method === "POST") {
      lastScanBody = body;
      res.writeHead(201, { "Content-Type": "application/json", Location: "/v0.1/scan/99" });
      res.end(JSON.stringify({ task_id: "99" }));
      return;
    }
    if (u.pathname === "/v0.1/scan/99/issues" && req.method === "GET") {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "legacy scan endpoint only" }));
      return;
    }
    if (u.pathname === "/v0.1/scan/99" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        id: "99",
        urls: ["http://127.0.0.1:18743/"],
        issues_source: "sitemap-origin-fallback",
        warnings: ["Audit.issues() not supported by Montoya; using target-origin siteMap().issues() fallback"],
        issues: [{ name: "Strict transport security not enforced", severity: "low", confidence: "certain", origin: "http://127.0.0.1:18743", path: "/" }],
      }));
      return;
    }
    if (req.url === "/v0.1/target/sitemap" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify([
        { host: "127.0.0.1", port: 18743, protocol: "http", path: "/" },
        { host: "127.0.0.1", port: 18743, protocol: "http", path: "/app" },
        { host: "127.0.0.1", port: 40331, protocol: "http", path: "/unrelated" },
      ]));
      return;
    }
    if (req.url === "/v0.1/bambda" && req.method === "POST") {
      lastBambdaBody = body;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, status: "LOADED_WITHOUT_ERRORS", errors: [] }));
      return;
    }
    if (req.url === "/v0.1/proxy/history" && req.method === "POST") {
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "should never hit POST /v0.1/proxy/history" }));
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ messages: [], include: [], exclude: [], rules: [] }));
  });
  proMock.listen(0, "127.0.0.1");
  await once(proMock, "listening");
  t.after(() => new Promise((r) => proMock.close(r)));
  const restClient = new BurpClient({
    host: "127.0.0.1", port: 8080, apiPort: proMock.address().port,
    apiKey: "", edition: "pro", apiKeyMode: "auto",
  });

  // D3: start_scan accepts captured_requests without urls
  const scanRes = await scanner.start_scan({
    scan_mode: "passive_audit",
    captured_requests: [{ url: "http://127.0.0.1:18743/", request: "GET / HTTP/1.1\r\nHost: 127.0.0.1:18743\r\n\r\n", response: "HTTP/1.1 200 OK\r\n\r\nhi" }],
  }, restClient);
  assert.equal(scanRes.task_id, "99");
  assert.equal(lastScanBody.captured_requests.length, 1);

  // D1: get_scan_issues surfaces fallback issues + issues_source + warnings
  const issRes = await scanner.get_scan_issues({ task_id: "99" }, restClient);
  assert.equal(issRes.count, 1);
  assert.equal(issRes.issues_source, "sitemap-origin-fallback");
  assert.equal(issRes.warnings.length, 1);

  // D8: spider_get_discovered_urls filters strictly by task_id origin (excludes port 40331)
  const discRes = await spider.spider_get_discovered_urls({ task_id: "99" }, restClient);
  assert.deepEqual(discRes.urls, ["http://127.0.0.1:18743/", "http://127.0.0.1:18743/app"]);

  // D5: burp_import_bambda forwards metadata options
  await pro.burp_import_bambda({
    script: "return true;",
    name: "Custom",
    function: "VIEW_FILTER",
    location: "PROXY_HTTP_HISTORY",
  }, restClient);
  assert.equal(lastBambdaBody.function, "VIEW_FILTER");
  assert.equal(lastBambdaBody.location, "PROXY_HTTP_HISTORY");

  // D10: session_info reports both local_store and live_burp when REST is reachable
  const { SESSION_TOOLS } = await import("../dist/modules/session.js");
  const session = Object.fromEntries(SESSION_TOOLS.map((x) => [x.name, x.handler]));
  const sInfo = await session.session_info({}, restClient);
  assert.equal(sInfo.stats_scope, "local_store_and_live_burp");
  assert.ok(sInfo.local_store);
  assert.ok(sInfo.live_burp);
  assert.equal(sInfo.live_burp.proxy_history_count, 0);
});

it("deep: covers X1-X8 (transport size cap, issue pagination, scan apply_scope, history pagination, match/replace symmetry, uniform envelopes, lossy utf8)", async t => {
  const { boundToolPayloadForTransport } = await import("../dist/utils/validation.js");
  const { SCANNER_TOOLS } = await import("../dist/modules/scanner.js");
  const { PROXY_TOOLS } = await import("../dist/modules/proxy.js");
  const { EXTENSIONS_TOOLS } = await import("../dist/modules/extensions.js");
  const { REPORT_TOOLS } = await import("../dist/modules/report.js");

  const scanner = Object.fromEntries(SCANNER_TOOLS.map((x) => [x.name, x.handler]));
  const proxy = Object.fromEntries(PROXY_TOOLS.map((x) => [x.name, x.handler]));
  const ext = Object.fromEntries(EXTENSIONS_TOOLS.map((x) => [x.name, x.handler]));
  const report = Object.fromEntries(REPORT_TOOLS.map((x) => [x.name, x.handler]));

  // X1: global stdio payload cap shrinks >4 MiB payload safely
  const hugeIssues = Array.from({ length: 100 }, (_, i) => ({
    name: `Issue ${i}`,
    description: "x".repeat(70_000),
  }));
  const bounded = boundToolPayloadForTransport({
    status: "auditing",
    issues: hugeIssues,
    issue_events: hugeIssues.map((issue) => ({ issue })),
  });
  assert.equal(bounded.truncated, true);
  assert.ok(bounded.originalBytes > 4 * 1024 * 1024);
  assert.ok(Buffer.byteLength(bounded.text, "utf8") <= 4 * 1024 * 1024);
  const parsedBounded = JSON.parse(bounded.text);
  assert.equal(parsedBounded.truncated, true);
  assert.equal(parsedBounded.issue_events, undefined);

  // X5: decoder_decode flags lossy UTF-8 and exposes hex / output_encoding
  const decLossy = await decoder.decoder_decode({ input: "abc", format: "base64" });
  assert.equal(decLossy.lossy_utf8, true);
  assert.equal(decLossy.byte_length, 2);
  assert.equal(decLossy.hex, "69b7");
  const decHex = await decoder.decoder_decode({ input: "abc", format: "base64", output_encoding: "hex" });
  assert.equal(decHex.lossy_utf8, false);
  assert.equal(decHex.output, "69b7");
  const decB64 = await decoder.decoder_decode({ input: "69b7", format: "hex", output_encoding: "base64" });
  assert.equal(decB64.output, "abc=");

  // X1, X2, X3, X4, X8 against mock Pro REST server
  let lastScanPayload = null;
  const manyHistory = Array.from({ length: 5 }, (_, i) => ({
    id: i + 1,
    request: { url: `http://hist.local/p${i}`, method: "GET" },
    response: { statusCode: 200 },
  }));
  const manyIssues = Array.from({ length: 5 }, (_, i) => ({
    name: `Issue-${i}`,
    severity: "low",
    confidence: "certain",
    origin: "http://127.0.0.1:18743",
    path: `/p${i}`,
    description: `desc-${i}`,
    remediation: `rem-${i}`,
  }));

  const mockPro = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks).toString();
    const body = raw ? JSON.parse(raw) : {};
    const u = new URL(req.url, "http://127.0.0.1");

    if (u.pathname === "/v0.1/burp/version" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ edition: "Burp Suite Professional", version: "2026.11" }));
      return;
    }
    if (u.pathname === "/v0.1/scan" && req.method === "POST") {
      lastScanPayload = body;
      res.writeHead(201, { "Content-Type": "application/json", Location: "/v0.1/scan/12" });
      res.end(JSON.stringify({ task_id: "12" }));
      return;
    }
    if (u.pathname === "/v0.1/scan" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify([{ id: "12", kind: "audit", status: "auditing" }]));
      return;
    }
    if (u.pathname === "/v0.1/scan/12/issues" && req.method === "GET") {
      const limit = Number(u.searchParams.get("limit") ?? 50);
      const offset = Number(u.searchParams.get("offset") ?? 0);
      const includeDesc = u.searchParams.get("include_descriptions") !== "false";
      const page = manyIssues.slice(offset, offset + limit).map((iss) =>
        includeDesc ? iss : { name: iss.name, severity: iss.severity, confidence: iss.confidence, origin: iss.origin, path: iss.path }
      );
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        total_available: manyIssues.length,
        offset,
        limit,
        truncated: offset + page.length < manyIssues.length,
        issues_source: "sitemap-origin-fallback",
        warnings: ["Audit.issues() fallback"],
        issues: page,
      }));
      return;
    }
    if (u.pathname === "/v0.1/proxy/history" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ messages: manyHistory }));
      return;
    }
    if (u.pathname === "/v0.1/proxy/match_replace_rules" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        rules: [{ id: "r1", rule_type: "request_header", match: "X-A", replace: "X-B", is_simple_match: true, enabled: true, comment: "" }],
      }));
      return;
    }
    if (u.pathname === "/v0.1/extensions" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify([{ id: "ext1", name: "Bridge" }]));
      return;
    }
    if (u.pathname === "/v0.1/knowledge_base/issue_definitions" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify([{ type_index: 1, name: "XSS" }]));
      return;
    }
    if (u.pathname === "/v0.1/target/sitemap" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify([{
        host: "big.local",
        protocol: "http",
        port: 80,
        path: "/",
        issues: Array.from({ length: 120 }, (_, i) => ({
          type_index: 1,
          name: `BigIssue-${i}`,
          severity: "high",
          confidence: "certain",
          path: `/${i}`,
          description: "D".repeat(30_000),
          remediation: "Fix",
        })),
      }]));
      return;
    }
    res.writeHead(404);
    res.end(JSON.stringify({ error: "not found" }));
  });
  mockPro.listen(0, "127.0.0.1");
  await once(mockPro, "listening");
  t.after(() => new Promise((r) => mockPro.close(r)));
  const client = new BurpClient({
    host: "127.0.0.1", port: 8080, apiPort: mockPro.address().port,
    apiKey: "", edition: "pro", apiKeyMode: "auto",
  });

  // X8: apply_scope defaults to false
  await scanner.start_scan({ urls: ["http://127.0.0.1:18744/"], scan_mode: "passive_audit" }, client);
  assert.equal(lastScanPayload.apply_scope, false);

  // X1: paginated get_scan_issues with limit/offset & include_descriptions:false
  const issPage = await scanner.get_scan_issues({ task_id: "12", limit: 2, offset: 1, include_descriptions: false }, client);
  assert.equal(issPage.total_available, 5);
  assert.equal(issPage.returned, 2);
  assert.equal(issPage.truncated, true);
  assert.equal(issPage.issues[0].name, "Issue-1");
  assert.equal(issPage.issues[0].description, "");

  // X2: get_proxy_history total_available vs returned + offset
  const histPage = await proxy.get_proxy_history({ limit: 2, offset: 1 }, client);
  assert.equal(histPage.total, 5);
  assert.equal(histPage.total_available, 5);
  assert.equal(histPage.returned, 2);
  assert.equal(histPage.truncated, true);
  assert.equal(histPage.items[0].id, 2);

  // X3: list_proxy_match_replace_rules normalizes canonical MCP keys
  const mrList = await proxy.list_proxy_match_replace_rules({}, client);
  assert.equal(mrList.count, 1);
  assert.equal(mrList.rules[0].match_type, "request_header");
  assert.equal(mrList.rules[0].match_condition, "X-A");
  assert.equal(mrList.rules[0].replace_string, "X-B");
  assert.equal(mrList.rules[0].is_regex, false);

  // X4: uniform {mode, count, items} envelopes
  const exts = await ext.extensions_list({}, client);
  assert.equal(exts.mode, "burp-rest-api");
  assert.equal(exts.count, 1);
  assert.equal(exts.items[0].id, "ext1");
  const scans = await scanner.list_scans({}, client);
  assert.equal(scans.mode, "burp-rest-api");
  assert.equal(scans.count, 1);
  assert.equal(scans.items[0].id, "12");
  const defs = await scanner.get_issue_definitions({}, client);
  assert.equal(defs.mode, "burp-rest-api");
  assert.equal(defs.count, 1);
  assert.equal(defs.items[0].name, "XSS");

  // X1: report_export omits bulky inline report (>3 MiB) when output_path is supplied
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const tmpReport = path.join(os.tmpdir(), `burp-rep-${Date.now()}.md`);
  t.after(() => { if (fs.existsSync(tmpReport)) fs.unlinkSync(tmpReport); });
  const bigRep = await report.report_export({ format: "markdown", output_path: tmpReport }, client);
  assert.equal(bigRep.truncated, true);
  assert.equal(bigRep.omitted_inline_report, true);
  assert.ok(bigRep.bytes_written > 3 * 1024 * 1024);
  assert.ok(fs.existsSync(tmpReport));
});

it("deep: session_info surfaces live Pro/bridge metadata and offline fallback hints", async (t) => {
  const { SESSION_TOOLS } = await import("../dist/modules/session.js");
  const session = Object.fromEntries(SESSION_TOOLS.map((x) => [x.name, x.handler]));

  const montoyaMock = http.createServer((req, res) => {
    const u = new URL(req.url, "http://127.0.0.1");
    if (u.pathname === "/v0.1/" || u.pathname === "/v0.1") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ bridge: "burp-mcp-pro-bridge", montoya: true, pro: true }));
      return;
    }
    if (u.pathname === "/v0.1/burp/version") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          edition: "Burp Suite Professional",
          version: "2026.11",
          bridge: true,
          bridge_type: "montoya",
        })
      );
      return;
    }
    if (u.pathname === "/v0.1/proxy/history") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ messages: [] }));
      return;
    }
    if (u.pathname === "/v0.1/target/scope") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ include: [], exclude: [] }));
      return;
    }
    if (u.pathname === "/v0.1/proxy/match_replace_rules") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ rules: [] }));
      return;
    }
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  });
  montoyaMock.listen(0, "127.0.0.1");
  await once(montoyaMock, "listening");
  t.after(() => montoyaMock.close());

  const { port: livePort } = montoyaMock.address();
  const liveClient = new BurpClient({
    host: "127.0.0.1",
    port: 8080,
    apiPort: livePort,
    apiKey: "",
    edition: "auto",
    apiKeyMode: "auto",
  });
  const liveInfo = await session.session_info({}, liveClient);
  assert.equal(liveInfo.rest_api_reachable, true);
  assert.equal(liveInfo.hint, undefined);
  assert.equal(liveInfo.live_burp.edition, "Burp Suite Professional");
  assert.equal(liveInfo.live_burp.version, "2026.11");
  assert.equal(liveInfo.live_burp.bridge, true);
  assert.equal(liveInfo.live_burp.bridge_type, "montoya");
  assert.equal(liveInfo.live_burp.pro, true);

  // Obtain an unused closed port for offline hint verification
  const deadSrv = http.createServer();
  deadSrv.listen(0, "127.0.0.1");
  await once(deadSrv, "listening");
  const { port: closedPort } = deadSrv.address();
  await new Promise((r) => deadSrv.close(r));

  const autoOfflineClient = new BurpClient({
    host: "127.0.0.1",
    port: 8080,
    apiPort: closedPort,
    apiKey: "",
    edition: "auto",
    apiKeyMode: "auto",
  });
  const autoOfflineInfo = await session.session_info({}, autoOfflineClient);
  assert.equal(autoOfflineInfo.rest_api_reachable, false);
  assert.match(autoOfflineInfo.hint, /BURP_EDITION=pro/);

  const proOfflineClient = new BurpClient({
    host: "127.0.0.1",
    port: 8080,
    apiPort: closedPort,
    apiKey: "",
    edition: "pro",
    apiKeyMode: "auto",
  });
  const proOfflineInfo = await session.session_info({}, proOfflineClient);
  assert.equal(proOfflineInfo.rest_api_reachable, false);
  assert.match(proOfflineInfo.hint, /BURP_EDITION=pro is configured/);
  assert.match(proOfflineInfo.hint, /burpsuite-mcp-bridge\.jar/);
});
