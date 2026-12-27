package com.burpmcp.bridge;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.EnhancedCapability;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.bambda.BambdaImportResult;
import burp.api.montoya.burpsuite.TaskExecutionEngine;
import burp.api.montoya.core.Version;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.intruder.HttpRequestTemplate;
import burp.api.montoya.organizer.OrganizerItem;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.proxy.ProxyWebSocketMessage;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.bchecks.BCheckImportResult;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.net.InetSocketAddress;
import java.net.URI;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;

/**
 * Full Burp Suite Professional / Community Montoya Bridge for burpsuite-mcp.
 * Exposes all REST endpoints expected by burpsuite-mcp on 127.0.0.1:1337.
 */
public final class MontoyaBridgeExtension implements BurpExtension {
    private static final String BRIDGE_ID = "burp-mcp-pro-bridge";
    private static final String BRIDGE_NAME = "BurpSuite MCP Full Pro Bridge (Montoya)";
    private static final String BRIDGE_VERSION = "1.0.0";

    private MontoyaApi api;
    private ProxyManager proxyMgr;
    private ProFeaturesManager proMgr;
    private MontoyaPowerFeaturesManager powerMgr;
    private HttpServer server;
    private String apiKey = "";
    private final List<String> outputLog = new CopyOnWriteArrayList<>();

    @Override
    public Set<EnhancedCapability> enhancedCapabilities() {
        return EnumSet.noneOf(EnhancedCapability.class);
    }

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;

        api.extension().setName(BRIDGE_NAME);
        this.proxyMgr = new ProxyManager(api);
        this.proMgr = new ProFeaturesManager(api);
        this.powerMgr = new MontoyaPowerFeaturesManager(api);

        api.proxy().registerRequestHandler(proxyMgr);
        api.proxy().registerResponseHandler(proxyMgr);

        int port = 1337;
        String envPort = System.getenv("BURP_API_PORT");
        if (envPort != null && !envPort.isBlank()) {
            try { port = Integer.parseInt(envPort.trim()); } catch (NumberFormatException ignored) {}
        }
        String envKey = System.getenv("BURP_API_KEY");
        this.apiKey = envKey == null ? "" : envKey;

        try {
            this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
            this.server.createContext("/", this::handleHttp);
            this.server.setExecutor(Executors.newFixedThreadPool(6));
            this.server.start();
            log("[" + BRIDGE_NAME + " v" + BRIDGE_VERSION + "] Listening on http://127.0.0.1:" + port
                + " (edition=" + api.burpSuite().version().edition()
                + ", api_key=" + (apiKey.isEmpty() ? "disabled" : "configured") + ")");
        } catch (Exception e) {
            api.logging().logToError("[" + BRIDGE_NAME + "] Failed to start HTTP server on port " + port, e);
            return;
        }

        api.extension().registerUnloadingHandler(() -> {
            log("[" + BRIDGE_NAME + "] Unloading...");
            if (proxyMgr != null) proxyMgr.releaseAll();
            if (proMgr != null) proMgr.shutdown();
            if (powerMgr != null) powerMgr.shutdown();
            if (server != null) server.stop(0);
        });
    }

    private void log(String msg) {
        api.logging().logToOutput(msg);
        outputLog.add(msg);
        while (outputLog.size() > 300) {
            outputLog.remove(0);
        }
    }

    private void handleHttp(HttpExchange exchange) {
        try {
            String path = BridgeSupport.checkAuthAndStripPath(exchange, apiKey);
            if (path == null) {
                BridgeSupport.sendJson(exchange, 401, Map.of("error", "Unauthorized"));
                return;
            }
            String method = exchange.getRequestMethod().toUpperCase(Locale.ROOT);
            Map<String, String> query = BridgeSupport.parseQuery(exchange.getRequestURI().getRawQuery());

            // ── Root / Core / Version ─────────────────────────
            if ("GET".equals(method) && ("/v0.1".equals(path) || "/v0.1/".equals(path))) {
                BridgeSupport.sendJson(exchange, 200, Map.of(
                    "bridge", BRIDGE_ID,
                    "version", BRIDGE_VERSION,
                    "montoya", true,
                    "edition", api.burpSuite().version().edition().name(),
                    "pro", proMgr.isProfessional()
                ));
                return;
            }

            if ("GET".equals(method) && ("/v0.1/burp/version".equals(path) || "/burp/versions".equals(path))) {
                Version v = api.burpSuite().version();
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("edition", v.name());
                out.put("edition_enum", v.edition().name());
                out.put("version", v.toString());
                out.put("buildNumber", v.buildNumber());
                out.put("project", Map.of("id", api.project().id(), "name", api.project().name()));
                out.put("bridge", true);
                out.put("bridge_type", "montoya");
                BridgeSupport.sendJson(exchange, 200, out);
                return;
            }

            if ("GET".equals(method) && "/v0.1/burp/configuration".equals(path)) {
                String json = api.burpSuite().exportProjectOptionsAsJson();
                BridgeSupport.sendJson(exchange, 200, JsonCodec.parse(json));
                return;
            }

            if ("PUT".equals(method) && "/v0.1/burp/configuration".equals(path)) {
                String raw = BridgeSupport.readBodyString(exchange);
                Map<String, Object> incoming = JsonCodec.parseStrictObject(raw);
                if (incoming.isEmpty()) {
                    BridgeSupport.sendJson(exchange, 400, Map.of("error", "Configuration body must be a non-empty JSON object"));
                    return;
                }
                String beforeRaw = api.burpSuite().exportProjectOptionsAsJson();
                Map<String, Object> beforeMap = JsonCodec.parseObject(beforeRaw);
                List<String> unknownKeys = new ArrayList<>();
                collectUnknownConfigKeys(incoming, beforeMap, "", unknownKeys);
                if (!unknownKeys.isEmpty()) {
                    BridgeSupport.sendJson(exchange, 400, Map.of(
                        "error", "Unknown configuration key(s): " + String.join(", ", unknownKeys),
                        "unknown_keys", unknownKeys
                    ));
                    return;
                }
                api.burpSuite().importProjectOptionsFromJson(raw);
                String afterRaw = api.burpSuite().exportProjectOptionsAsJson();
                BridgeSupport.sendJson(exchange, 200, Map.of(
                    "updated", true,
                    "changed", !beforeRaw.equals(afterRaw),
                    "applied_keys", new ArrayList<>(incoming.keySet())
                ));
                return;
            }

            if ("/v0.1/burp/task_engine".equals(path)) {
                TaskExecutionEngine engine = api.burpSuite().taskExecutionEngine();
                if ("POST".equals(method) || "PUT".equals(method)) {
                    Map<String, Object> body = BridgeSupport.readJsonBody(exchange);
                    String desired = Optional.ofNullable(BridgeSupport.optionalString(body.get("state"), "state")).orElse("").toUpperCase(Locale.ROOT);
                    if ("PAUSED".equals(desired)) {
                        engine.setState(TaskExecutionEngine.TaskExecutionEngineState.PAUSED);
                    } else if ("RUNNING".equals(desired)) {
                        engine.setState(TaskExecutionEngine.TaskExecutionEngineState.RUNNING);
                    } else {
                        BridgeSupport.sendJson(exchange, 400, Map.of("error", "state must be RUNNING or PAUSED"));
                        return;
                    }
                }
                BridgeSupport.sendJson(exchange, 200, Map.of("state", engine.getState().name()));
                return;
            }

            // ── Proxy History & WebSockets ────────────────────
            if ("GET".equals(method) && "/v0.1/proxy/history".equals(path)) {
                boolean includeBody = !"false".equalsIgnoreCase(query.getOrDefault("include_body", "true"));
                String filter = query.getOrDefault("filter", "").toLowerCase(Locale.ROOT);
                Integer limit = BridgeSupport.parsePositiveIntParam(query, "limit");
                Integer parsedOffset = BridgeSupport.parseNonNegativeIntParam(query, "offset");
                int offset = parsedOffset != null ? parsedOffset : 0;
                boolean inScopeOnly = "true".equalsIgnoreCase(query.get("in_scope"));

                List<ProxyHttpRequestResponse> raw = api.proxy().history();
                List<Map<String, Object>> filtered = new ArrayList<>();
                for (int i = 0; i < raw.size(); i++) {
                    ProxyHttpRequestResponse item = raw.get(i);
                    HttpRequest req = item.finalRequest() != null ? item.finalRequest() : item.request();
                    if (inScopeOnly && (req == null || !req.isInScope())) continue;
                    String reqUrl = req != null && req.url() != null ? req.url() : "";
                    if (!filter.isEmpty() && !reqUrl.toLowerCase(Locale.ROOT).contains(filter)) {
                        continue;
                    }
                    filtered.add(BridgeSupport.serializeProxyEntry(item, i + 1, includeBody, 16384));
                }
                int totalAvailable = filtered.size();
                int from = Math.min(offset, totalAvailable);
                int to = limit != null ? Math.min(from + limit, totalAvailable) : totalAvailable;
                List<Map<String, Object>> page = filtered.subList(from, to);
                BridgeSupport.sendJson(exchange, 200, Map.of(
                    "total_available", totalAvailable,
                    "offset", offset,
                    "returned", page.size(),
                    "messages", page
                ));
                return;
            }

            if ("GET".equals(method) && path.startsWith("/v0.1/proxy/history/") && path.endsWith("/annotations")) {
                throw new IllegalArgumentException("Use PUT for /v0.1/proxy/history/{id}/annotations");
            }

            if ("PUT".equals(method) && path.matches("/v0\\.1/proxy/history/[0-9]+/annotations")) {
                String[] parts = path.split("/");
                int targetId = BridgeSupport.optionalInt(parts[4], "id");
                Map<String, Object> body = BridgeSupport.readJsonBody(exchange);
                Map<String, Object> res = powerMgr.annotateProxyItem(targetId, body);
                if (res == null) {
                    BridgeSupport.sendJson(exchange, 404, Map.of("error", "Proxy history item not found"));
                } else {
                    BridgeSupport.sendJson(exchange, 200, res);
                }
                return;
            }

            if ("GET".equals(method) && path.startsWith("/v0.1/proxy/history/")) {
                int targetId = BridgeSupport.optionalInt(path.substring(path.lastIndexOf('/') + 1), "id");
                if (targetId < 1) {
                    throw new IllegalArgumentException("id must be a positive integer >= 1");
                }
                List<ProxyHttpRequestResponse> raw = api.proxy().history();
                ProxyHttpRequestResponse match = null;
                for (ProxyHttpRequestResponse item : raw) {
                    if (item.id() == targetId) { match = item; break; }
                }
                if (match == null && targetId >= 1 && targetId <= raw.size()) {
                    match = raw.get(targetId - 1);
                }
                if (match == null) {
                    BridgeSupport.sendJson(exchange, 404, Map.of("error", "Proxy history item not found"));
                } else {
                    BridgeSupport.sendJson(exchange, 200, BridgeSupport.serializeProxyEntry(match, targetId, true, 100000));
                }
                return;
            }

            if ("GET".equals(method) && "/v0.1/proxy/websockets".equals(path)) {
                String filter = query.getOrDefault("filter", "").toLowerCase(Locale.ROOT);
                String dirFilter = query.getOrDefault("direction", "").toUpperCase(Locale.ROOT);
                if (!dirFilter.isEmpty()
                    && !"CLIENT_TO_SERVER".equals(dirFilter) && !"SERVER_TO_CLIENT".equals(dirFilter)) {
                    throw new IllegalArgumentException("direction must be CLIENT_TO_SERVER or SERVER_TO_CLIENT");
                }
                Integer limit = BridgeSupport.parsePositiveIntParam(query, "limit");

                List<ProxyWebSocketMessage> wsList = api.proxy().webSocketHistory();
                List<Map<String, Object>> messages = new ArrayList<>();
                for (ProxyWebSocketMessage ws : wsList) {
                    if (!dirFilter.isEmpty() && !ws.direction().name().equals(dirFilter)) continue;
                    String url = ws.upgradeRequest() != null ? ws.upgradeRequest().url() : "";
                    String payload = ws.payload() != null ? ws.payload().toString() : "";
                    if (!filter.isEmpty() && !url.toLowerCase(Locale.ROOT).contains(filter)
                        && !payload.toLowerCase(Locale.ROOT).contains(filter)) {
                        continue;
                    }
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", ws.id());
                    m.put("web_socket_id", ws.webSocketId());
                    m.put("direction", ws.direction().name());
                    m.put("url", url);
                    m.put("listener_port", ws.listenerPort());
                    m.put("time", ws.time() != null ? ws.time().toString() : null);
                    m.put("payload", BridgeSupport.safePrefix(payload, 32768));
                    m.put("payload_size", ws.payload() != null ? ws.payload().length() : 0);
                    m.put("edited_payload", ws.editedPayload() != null ? BridgeSupport.safePrefix(ws.editedPayload().toString(), 32768) : null);
                    messages.add(m);
                    if (limit != null && messages.size() >= limit) break;
                }
                BridgeSupport.sendJson(exchange, 200, Map.of("count", messages.size(), "messages", messages));
                return;
            }

            // ── Proxy Intercept & Match/Replace ───────────────
            if ("PUT".equals(method) && ("/v0.1/proxy/intercept_requests".equals(path) || "/v0.1/proxy/intercept_responses".equals(path))) {
                Map<String, Object> body = BridgeSupport.readJsonBody(exchange);
                boolean enabled = parseInterceptEnabled(body);
                BridgeSupport.sendJson(exchange, 200, proxyMgr.setIntercept(path.endsWith("intercept_requests"), enabled));
                return;
            }

            if ("GET".equals(method) && "/v0.1/proxy/intercept_requests".equals(path)) {
                BridgeSupport.sendJson(exchange, 200, Map.of("requests", proxyMgr.listPending()));
                return;
            }

            if ("POST".equals(method) && path.startsWith("/v0.1/proxy/intercept_requests/")) {
                String[] parts = path.replaceAll("^/+|/+$", "").split("/");
                if (parts.length == 5 && ("forward".equals(parts[4]) || "drop".equals(parts[4]))) {
                    String itemId = parts[3];
                    String action = parts[4];
                    Map<String, Object> body = BridgeSupport.readJsonBody(exchange);
                    String modReq = "forward".equals(action) ? BridgeSupport.optionalString(body.get("request"), "request") : null;
                    boolean ok = proxyMgr.resolvePending(itemId, action, modReq);
                    BridgeSupport.sendJson(exchange, ok ? 200 : 404,
                        ok ? Map.of("ok", true, "id", itemId, "action", action)
                           : Map.of("error", "Intercepted request not found", "id", itemId));
                    return;
                }
            }

            if ("GET".equals(method) && "/v0.1/proxy/match_replace_rules".equals(path)) {
                BridgeSupport.sendJson(exchange, 200, Map.of("rules", proxyMgr.listRules()));
                return;
            }

            if ("POST".equals(method) && "/v0.1/proxy/match_replace_rules".equals(path)) {
                Map<String, Object> body = BridgeSupport.readJsonBody(exchange);
                BridgeSupport.sendJson(exchange, 201, proxyMgr.addRule(body).toMap());
                return;
            }

            if ("DELETE".equals(method) && path.startsWith("/v0.1/proxy/match_replace_rules/")) {
                String ruleId = path.substring(path.lastIndexOf('/') + 1);
                boolean deleted = proxyMgr.deleteRule(ruleId);
                BridgeSupport.sendJson(exchange, deleted ? 200 : 404, Map.of("deleted", deleted, "id", ruleId));
                return;
            }

            // ── Target Sitemap & Scope ────────────────────────
            if ("GET".equals(method) && "/v0.1/target/sitemap".equals(path)) {
                String hostFilter = query.getOrDefault("host", query.getOrDefault("base_url", ""));
                List<AuditIssue> allIssues = api.siteMap().issues();

                Map<String, List<Map<String, Object>>> issuesByUrl = new HashMap<>();
                for (AuditIssue issue : allIssues) {
                    String bUrl = issue.baseUrl() != null ? issue.baseUrl() : "";
                    issuesByUrl.computeIfAbsent(bUrl, k -> new ArrayList<>()).add(BridgeSupport.serializeIssue(issue));
                }

                List<HttpRequestResponse> rrList = api.siteMap().requestResponses();
                List<Map<String, Object>> nodes = new ArrayList<>();
                String normFilter = hostFilter.toLowerCase(Locale.ROOT);
                for (int i = 0; i < rrList.size(); i++) {
                    HttpRequestResponse item = rrList.get(i);
                    String itemHost = item.httpService() != null ? item.httpService().host().toLowerCase(Locale.ROOT) : "";
                    String rawUrl = item.request() != null && item.request().url() != null ? item.request().url() : "";
                    String itemUrl = rawUrl.toLowerCase(Locale.ROOT);
                    if (!normFilter.isEmpty() && !itemHost.contains(normFilter) && !itemUrl.contains(normFilter)) {
                        continue;
                    }
                    List<Map<String, Object>> matched = issuesByUrl.get(rawUrl);
                    nodes.add(BridgeSupport.serializeSiteMapEntry(item, i + 1, matched, false, 4096));
                }
                BridgeSupport.sendJson(exchange, 200, nodes);
                return;
            }

            if ("GET".equals(method) && "/v0.1/target/scope".equals(path)) {
                BridgeSupport.sendJson(exchange, 200, readLiveScope());
                return;
            }

            if ("GET".equals(method) && "/v0.1/target/scope/check".equals(path)) {
                String u = query.getOrDefault("url", "");
                boolean inScope = !u.isEmpty() && api.scope().isInScope(u);
                BridgeSupport.sendJson(exchange, 200, Map.of("inScope", inScope));
                return;
            }

            if ("PUT".equals(method) && "/v0.1/target/scope".equals(path)) {
                Map<String, Object> body = BridgeSupport.readJsonBody(exchange);
                BridgeSupport.sendJson(exchange, 200, replaceScope(body));
                return;
            }

            // ── Scanner, Issues, BChecks & Bambda (Pro!) ──────
            if ("POST".equals(method) && "/v0.1/scan".equals(path)) {
                if (!proMgr.isProfessional()) {
                    BridgeSupport.sendJson(exchange, 501, Map.of("error", "Endpoint not supported by Community Bridge"));
                    return;
                }
                Map<String, Object> body = BridgeSupport.readJsonBody(exchange);
                Map<String, Object> task = proMgr.startScan(body);
                String taskId = String.valueOf(task.get("task_id"));
                BridgeSupport.sendJson(exchange, 201, task, Map.of("Location", "/v0.1/scan/" + taskId));
                return;
            }

            if ("GET".equals(method) && "/v0.1/scan".equals(path)) {
                if (!proMgr.isProfessional()) {
                    BridgeSupport.sendJson(exchange, 501, Map.of("error", "Endpoint not supported by Community Bridge"));
                    return;
                }
                BridgeSupport.sendJson(exchange, 200, proMgr.listScans());
                return;
            }

            if ("GET".equals(method) && path.matches("/v0.1/scan/[^/]+/issues")) {
                if (!proMgr.isProfessional()) {
                    BridgeSupport.sendJson(exchange, 501, Map.of("error", "Endpoint not supported by Community Bridge"));
                    return;
                }
                String[] parts = path.split("/");
                String taskId = parts[3];
                Integer limit = BridgeSupport.parsePositiveIntParam(query, "limit");
                int pageLimit = limit != null ? limit : 50;
                int offset = 0;
                if (query.containsKey("offset")) {
                    Integer parsedOff = BridgeSupport.optionalInt(query.get("offset"), "offset");
                    if (parsedOff == null || parsedOff < 0) {
                        throw new IllegalArgumentException("offset must be a non-negative integer >= 0");
                    }
                    offset = parsedOff;
                }
                boolean includeDesc = !"false".equalsIgnoreCase(query.getOrDefault("include_descriptions", "true"));
                Map<String, Object> page = proMgr.getScanIssuesPage(taskId, offset, pageLimit, includeDesc);
                BridgeSupport.sendJson(exchange, page != null ? 200 : 404,
                    page != null ? page : Map.of("error", "Scan task not found", "task_id", taskId));
                return;
            }

            if ("GET".equals(method) && path.startsWith("/v0.1/scan/")) {
                if (!proMgr.isProfessional()) {
                    BridgeSupport.sendJson(exchange, 501, Map.of("error", "Endpoint not supported by Community Bridge"));
                    return;
                }
                String taskId = path.substring(path.lastIndexOf('/') + 1);
                boolean includeEvents = "1".equals(query.get("events"))
                    || "true".equalsIgnoreCase(query.get("include_events"));
                boolean fullDetail = "1".equals(query.get("full"))
                    || "true".equalsIgnoreCase(query.get("full_detail"));
                Map<String, Object> detail = proMgr.getScan(taskId, includeEvents, fullDetail);
                BridgeSupport.sendJson(exchange, detail != null ? 200 : 404,
                    detail != null ? detail : Map.of("error", "Scan task not found", "task_id", taskId));
                return;
            }

            if ("DELETE".equals(method) && path.startsWith("/v0.1/scan/")) {
                String taskId = path.substring(path.lastIndexOf('/') + 1);
                boolean ok = proMgr.stopScan(taskId);
                BridgeSupport.sendJson(exchange, ok ? 200 : 404, Map.of("stopped", ok, "task_id", taskId));
                return;
            }

            if ("GET".equals(method) && ("/v0.1/issue-definitions".equals(path) || "/v0.1/knowledge_base/issue_definitions".equals(path))) {
                if (!proMgr.isProfessional()) {
                    BridgeSupport.sendJson(exchange, 501, Map.of("error", "Endpoint not supported by Community Bridge"));
                    return;
                }
                BridgeSupport.sendJson(exchange, 200, proMgr.listIssueDefinitions());
                return;
            }

            if ("GET".equals(method) && "/v0.1/scanner/issues".equals(path)) {
                String hostFilter = query.getOrDefault("host", "").toLowerCase(Locale.ROOT);
                String sevFilter = query.getOrDefault("severity", "").toLowerCase(Locale.ROOT);
                List<AuditIssue> issues = api.siteMap().issues();
                List<Map<String, Object>> out = new ArrayList<>();
                for (AuditIssue issue : issues) {
                    Map<String, Object> m = BridgeSupport.serializeIssue(issue);
                    String h = String.valueOf(m.getOrDefault("host", "")).toLowerCase(Locale.ROOT);
                    String bu = String.valueOf(m.getOrDefault("base_url", "")).toLowerCase(Locale.ROOT);
                    if (!hostFilter.isEmpty() && !h.contains(hostFilter) && !bu.contains(hostFilter)) continue;
                    if (!sevFilter.isEmpty() && !sevFilter.equals(String.valueOf(m.getOrDefault("severity", "")))) continue;
                    out.add(m);
                }
                BridgeSupport.sendJson(exchange, 200, Map.of("count", out.size(), "issues", out));
                return;
            }

            if ("POST".equals(method) && "/v0.1/scanner/bchecks".equals(path)) {
                if (!proMgr.isProfessional()) {
                    BridgeSupport.sendJson(exchange, 501, Map.of("error", "BChecks require Burp Suite Pro"));
                    return;
                }
                Map<String, Object> body = BridgeSupport.readJsonBody(exchange);
                String script = BridgeSupport.asString(body.get("script"));
                boolean enabled = Optional.ofNullable(BridgeSupport.asBool(body.get("enabled"))).orElse(true);
                if (script == null || script.isBlank()) {
                    BridgeSupport.sendJson(exchange, 400, Map.of("error", "script is required"));
                    return;
                }
                BCheckImportResult res = api.scanner().bChecks().importBCheck(script, enabled);
                BridgeSupport.sendJson(exchange, 200, Map.of(
                    "status", res.status().name(),
                    "ok", res.status() == BCheckImportResult.Status.LOADED_WITHOUT_ERRORS,
                    "errors", res.importErrors()
                ));
                return;
            }

            if ("POST".equals(method) && "/v0.1/bambda".equals(path)) {
                Map<String, Object> body = BridgeSupport.readJsonBody(exchange);
                String rawScript = body.containsKey("script")
                    ? BridgeSupport.optionalString(body.get("script"), "script")
                    : BridgeSupport.optionalString(body.get("source"), "source");
                if (rawScript == null || rawScript.isBlank()) {
                    BridgeSupport.sendJson(exchange, 400, Map.of("error", "script (or source) is required"));
                    return;
                }
                String bambdaId = Optional.ofNullable(BridgeSupport.optionalString(body.get("id"), "id"))
                    .filter(s -> !s.isBlank())
                    .orElse(UUID.randomUUID().toString());
                String name = Optional.ofNullable(BridgeSupport.optionalString(body.get("name"), "name"))
                    .filter(s -> !s.isBlank())
                    .orElse("MCP Bambda");
                String function = Optional.ofNullable(BridgeSupport.optionalString(body.get("function"), "function"))
                    .filter(s -> !s.isBlank())
                    .orElse("VIEW_FILTER");
                String location = Optional.ofNullable(BridgeSupport.optionalString(body.get("location"), "location"))
                    .filter(s -> !s.isBlank())
                    .orElse("PROXY_HTTP_HISTORY");

                String yamlDoc = buildBambdaYamlDocument(rawScript, bambdaId, name, function, location);
                BambdaImportResult res = api.bambda().importBambda(yamlDoc);
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("status", res.status().name());
                out.put("ok", res.status() == BambdaImportResult.Status.LOADED_WITHOUT_ERRORS);
                out.put("errors", res.importErrors());
                out.put("id", bambdaId);
                out.put("name", name);
                out.put("function", function);
                out.put("location", location);
                BridgeSupport.sendJson(exchange, 200, out);
                return;
            }

            // ── Collaborator OAST (Pro!) ──────────────────────
            if ("GET".equals(method) && "/v0.1/collaborator/status".equals(path)) {
                if (!proMgr.isProfessional()) {
                    BridgeSupport.sendJson(exchange, 501, Map.of("error", "Collaborator requires Burp Suite Pro"));
                    return;
                }
                BridgeSupport.sendJson(exchange, 200, proMgr.collaboratorStatus());
                return;
            }

            if ("POST".equals(method) && "/v0.1/collaborator/generate".equals(path)) {
                if (!proMgr.isProfessional()) {
                    BridgeSupport.sendJson(exchange, 501, Map.of("error", "Collaborator requires Burp Suite Pro"));
                    return;
                }
                Map<String, Object> body = BridgeSupport.readJsonBody(exchange);
                BridgeSupport.sendJson(exchange, 200, proMgr.generateCollaboratorPayload(body));
                return;
            }

            if ("GET".equals(method) && "/v0.1/collaborator/interactions".equals(path)) {
                if (!proMgr.isProfessional()) {
                    BridgeSupport.sendJson(exchange, 501, Map.of("error", "Collaborator requires Burp Suite Pro"));
                    return;
                }
                String filterId = query.getOrDefault("interaction_id", query.getOrDefault("payload_id", ""));
                String secretKey = query.getOrDefault("secret_key", "");
                BridgeSupport.sendJson(exchange, 200, proMgr.pollCollaboratorInteractions(filterId, secretKey));
                return;
            }

            // ── Repeater / Intruder / Organizer UI ────────────
            if ("POST".equals(method) && "/v0.1/repeater".equals(path)) {
                Map<String, Object> body = BridgeSupport.readJsonBody(exchange);
                BridgeSupport.requireRequestContent(body);
                HttpService svc = BridgeSupport.resolveService(body, null);
                HttpRequest req = BridgeSupport.buildHttpRequest(body, svc);
                String tab = Optional.ofNullable(BridgeSupport.optionalString(body.get("tab_name"), "tab_name")).orElse("MCP");
                api.repeater().sendToRepeater(req, tab);
                BridgeSupport.sendJson(exchange, 200, uiQueueResponse("Burp Repeater", svc, Map.of("tab", tab)));
                return;
            }

            if ("POST".equals(method) && "/v0.1/intruder".equals(path)) {
                Map<String, Object> body = BridgeSupport.readJsonBody(exchange);
                BridgeSupport.requireRequestContent(body);
                HttpService svc = BridgeSupport.resolveService(body, null);
                String rawMarked = BridgeSupport.optionalString(body.get("request_template"), "request_template");
                String tab = Optional.ofNullable(BridgeSupport.optionalString(body.get("tab_name"), "tab_name")).orElse("MCP");
                if (rawMarked != null && !rawMarked.isBlank() && rawMarked.contains("§")) {
                    HttpRequestTemplate tmpl = BridgeSupport.buildIntruderTemplate(rawMarked);
                    api.intruder().sendToIntruder(svc, tmpl, tab);
                } else {
                    HttpRequest req = BridgeSupport.buildHttpRequest(body, svc);
                    api.intruder().sendToIntruder(req, tab);
                }
                BridgeSupport.sendJson(exchange, 200, uiQueueResponse("Burp Intruder", svc, Map.of("tab", tab)));
                return;
            }

            if ("GET".equals(method) && "/v0.1/organizer".equals(path)) {
                Integer limit = BridgeSupport.parsePositiveIntParam(query, "limit");
                List<OrganizerItem> items = api.organizer().items();
                List<Map<String, Object>> out = new ArrayList<>();
                for (OrganizerItem oi : items) {
                    Map<String, Object> m = BridgeSupport.serializeSiteMapEntry(oi, oi.id(), null, false, 4096);
                    m.put("status", oi.status() != null ? oi.status().name() : "UNKNOWN");
                    if (oi.annotations() != null && oi.annotations().hasNotes()) {
                        m.put("notes", oi.annotations().notes());
                    }
                    out.add(m);
                    if (limit != null && out.size() >= limit) break;
                }
                BridgeSupport.sendJson(exchange, 200, Map.of("count", out.size(), "items", out));
                return;
            }

            if ("POST".equals(method) && "/v0.1/organizer".equals(path)) {
                Map<String, Object> body = BridgeSupport.readJsonBody(exchange);
                Integer proxyId = BridgeSupport.optionalInt(body.get("proxy_history_id"), "proxy_history_id");
                if (proxyId != null) {
                    if (proxyId < 1) {
                        throw new IllegalArgumentException("proxy_history_id must be >= 1");
                    }
                    List<ProxyHttpRequestResponse> hist = api.proxy().history();
                    ProxyHttpRequestResponse match = null;
                    for (ProxyHttpRequestResponse item : hist) {
                        if (item.id() == proxyId) { match = item; break; }
                    }
                    if (match == null && proxyId <= hist.size()) match = hist.get(proxyId - 1);
                    if (match == null) {
                        BridgeSupport.sendJson(exchange, 404, Map.of("error", "Proxy history item not found"));
                        return;
                    }
                    HttpRequest req = match.finalRequest() != null ? match.finalRequest() : match.request();
                    HttpResponse resp = match.hasResponse() ? match.response() : null;
                    if (resp != null) api.organizer().sendToOrganizer(HttpRequestResponse.httpRequestResponse(req, resp));
                    else api.organizer().sendToOrganizer(req);
                    BridgeSupport.sendJson(exchange, 200, Map.of(
                        "queued_to_ui", true,
                        "loaded_in_ui", true,
                        "network_sent", false,
                        "proxy_history_id", proxyId,
                        "note", "Loaded request into Burp Organizer UI; no network traffic was sent."
                    ));
                    return;
                }
                BridgeSupport.requireRequestContent(body);
                HttpService svc = BridgeSupport.resolveService(body, null);
                HttpRequest req = BridgeSupport.buildHttpRequest(body, svc);
                String respRaw = BridgeSupport.optionalString(body.get("response"), "response");
                if (respRaw != null && !respRaw.isBlank()) {
                    api.organizer().sendToOrganizer(HttpRequestResponse.httpRequestResponse(req, HttpResponse.httpResponse(respRaw)));
                } else {
                    api.organizer().sendToOrganizer(req);
                }
                BridgeSupport.sendJson(exchange, 200, uiQueueResponse("Burp Organizer", svc, Map.of()));
                return;
            }

            // ── Extensions Self-Management ────────────────────
            if ("GET".equals(method) && "/v0.1/extensions".equals(path)) {
                BridgeSupport.sendJson(exchange, 200, List.of(Map.of(
                    "id", BRIDGE_ID,
                    "name", BRIDGE_NAME,
                    "version", BRIDGE_VERSION,
                    "state", "enabled",
                    "pro", proMgr.isProfessional(),
                    "filename", Optional.ofNullable(api.extension().filename()).orElse("")
                )));
                return;
            }

            if ("GET".equals(method) && ("/v0.1/extensions/" + BRIDGE_ID).equals(path)) {
                BridgeSupport.sendJson(exchange, 200, Map.of(
                    "id", BRIDGE_ID,
                    "name", BRIDGE_NAME,
                    "version", BRIDGE_VERSION,
                    "state", "enabled",
                    "pro", proMgr.isProfessional()
                ));
                return;
            }

            if ("GET".equals(method) && ("/v0.1/extensions/" + BRIDGE_ID + "/output").equals(path)) {
                BridgeSupport.sendJson(exchange, 200, Map.of(
                    "id", BRIDGE_ID,
                    "stdout", String.join("\n", outputLog),
                    "stderr", ""
                ));
                return;
            }

            if (("DELETE".equals(method) || "POST".equals(method)) && path.startsWith("/v0.1/extensions/" + BRIDGE_ID + "/output")) {
                outputLog.clear();
                BridgeSupport.sendJson(exchange, 200, Map.of("cleared", true));
                return;
            }

            if ("DELETE".equals(method) && ("/v0.1/extensions/" + BRIDGE_ID).equals(path)) {
                BridgeSupport.sendJson(exchange, 200, Map.of("unloading", true, "id", BRIDGE_ID));
                api.extension().unload();
                return;
            }

            // ── Power Montoya Features (HTTP/2, Engine, Cookies, SiteMap/Issue Add, Active WS, Native Report, User Options, Shutdown) ──
            if ("POST".equals(method) && "/v0.1/http/send".equals(path)) {
                BridgeSupport.sendJson(exchange, 200, powerMgr.httpSend(BridgeSupport.readJsonBody(exchange)));
                return;
            }
            if ("POST".equals(method) && "/v0.1/http/engine/send".equals(path)) {
                BridgeSupport.sendJson(exchange, 200, powerMgr.requestEngineSend(BridgeSupport.readJsonBody(exchange)));
                return;
            }
            if ("GET".equals(method) && "/v0.1/http/cookies".equals(path)) {
                BridgeSupport.sendJson(exchange, 200, powerMgr.listCookies(query.get("domain")));
                return;
            }
            if ("POST".equals(method) && "/v0.1/http/cookies".equals(path)) {
                BridgeSupport.sendJson(exchange, 200, powerMgr.setCookie(BridgeSupport.readJsonBody(exchange)));
                return;
            }
            if ("POST".equals(method) && "/v0.1/target/sitemap".equals(path)) {
                BridgeSupport.sendJson(exchange, 201, powerMgr.addSiteMapItem(BridgeSupport.readJsonBody(exchange)));
                return;
            }
            if ("POST".equals(method) && "/v0.1/scanner/issues".equals(path)) {
                BridgeSupport.sendJson(exchange, 201, powerMgr.addScannerIssue(BridgeSupport.readJsonBody(exchange)));
                return;
            }
            if ("POST".equals(method) && "/v0.1/scanner/report".equals(path)) {
                BridgeSupport.sendJson(exchange, 200, powerMgr.generateNativeReport(BridgeSupport.readJsonBody(exchange)));
                return;
            }
            if ("POST".equals(method) && "/v0.1/websockets/connect".equals(path)) {
                BridgeSupport.sendJson(exchange, 200, powerMgr.wsConnect(BridgeSupport.readJsonBody(exchange)));
                return;
            }
            if ("GET".equals(method) && "/v0.1/websockets".equals(path)) {
                BridgeSupport.sendJson(exchange, 200, powerMgr.wsList());
                return;
            }
            if ("POST".equals(method) && path.matches("/v0\\.1/websockets/[^/]+/send")) {
                String sessionId = path.split("/")[3];
                Map<String, Object> res = powerMgr.wsSend(sessionId, BridgeSupport.readJsonBody(exchange));
                if (res == null) BridgeSupport.sendJson(exchange, 404, Map.of("error", "WebSocket session not found"));
                else BridgeSupport.sendJson(exchange, 200, res);
                return;
            }
            if ("GET".equals(method) && path.matches("/v0\\.1/websockets/[^/]+/messages")) {
                String sessionId = path.split("/")[3];
                Integer sinceObj = BridgeSupport.parseNonNegativeIntParam(query, "since");
                Integer limitObj = BridgeSupport.parsePositiveIntParam(query, "limit");
                int since = sinceObj != null ? sinceObj : 0;
                int limit = limitObj != null ? limitObj : 100;
                boolean clear = "true".equalsIgnoreCase(query.getOrDefault("clear", "false"));
                Map<String, Object> res = powerMgr.wsMessages(sessionId, since, limit, clear);
                if (res == null) BridgeSupport.sendJson(exchange, 404, Map.of("error", "WebSocket session not found"));
                else BridgeSupport.sendJson(exchange, 200, res);
                return;
            }
            if ("DELETE".equals(method) && path.matches("/v0\\.1/websockets/[^/]+")) {
                String sessionId = path.split("/")[3];
                Map<String, Object> res = powerMgr.wsClose(sessionId);
                if (res == null) BridgeSupport.sendJson(exchange, 404, Map.of("error", "WebSocket session not found"));
                else BridgeSupport.sendJson(exchange, 200, res);
                return;
            }
            if ("GET".equals(method) && "/v0.1/burp/user_options".equals(path)) {
                BridgeSupport.sendJson(exchange, 200, powerMgr.getUserOptions());
                return;
            }
            if ("PUT".equals(method) && "/v0.1/burp/user_options".equals(path)) {
                BridgeSupport.sendJson(exchange, 200, powerMgr.updateUserOptions(BridgeSupport.readBodyString(exchange)));
                return;
            }
            if ("POST".equals(method) && "/v0.1/burp/shutdown".equals(path)) {
                String rawBody = BridgeSupport.readBodyString(exchange);
                Map<String, Object> body = (rawBody == null || rawBody.isBlank()) ? Map.of() : JsonCodec.parseStrictObject(rawBody);
                BridgeSupport.sendJson(exchange, 200, powerMgr.scheduleShutdown(body));
                return;
            }

            BridgeSupport.sendJson(exchange, 404, Map.of("error", "Endpoint not found in Montoya Bridge", "path", path));
        } catch (IllegalArgumentException bad) {
            try {
                BridgeSupport.sendJson(exchange, 400, Map.of("error", String.valueOf(bad.getMessage()), "type", "IllegalArgumentException"));
            } catch (Exception ignored) {}
        } catch (Exception e) {
            try {
                BridgeSupport.sendJson(exchange, 500, Map.of("error", String.valueOf(e.getMessage()), "type", e.getClass().getSimpleName()));
            } catch (Exception ignored) {}
        }
    }

    private static Map<String, Object> uiQueueResponse(String targetUi, HttpService svc, Map<String, Object> extra) {
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("queued_to_ui", true);
        res.put("loaded_in_ui", true);
        res.put("network_sent", false);
        res.put("host", svc.host());
        res.put("port", svc.port());
        res.put("protocol", svc.secure() ? "https" : "http");
        res.putAll(extra);
        res.put("note", "Loaded into " + targetUi + " UI; no network traffic was sent and target reachability was not checked.");
        return res;
    }

    private static boolean parseInterceptEnabled(Map<String, Object> body) {
        if (body.containsKey("intercept")) {
            Object raw = body.get("intercept");
            if (!(raw instanceof String s)) {
                throw new IllegalArgumentException("'intercept' must be 'enabled' or 'disabled'");
            }
            if ("enabled".equalsIgnoreCase(s)) return true;
            if ("disabled".equalsIgnoreCase(s)) return false;
            throw new IllegalArgumentException("'intercept' must be 'enabled' or 'disabled' (got '" + s + "')");
        }
        if (body.containsKey("enabled")) {
            Boolean val = BridgeSupport.optionalBool(body.get("enabled"), "enabled");
            if (val != null) return val;
        }
        throw new IllegalArgumentException("Body must specify boolean 'enabled' or 'intercept' ('enabled'|'disabled')");
    }

    private static void collectUnknownConfigKeys(Map<?, ?> incoming, Map<?, ?> known, String prefix, List<String> unknown) {
        if (known == null || known.isEmpty()) return;
        for (Map.Entry<?, ?> e : incoming.entrySet()) {
            String key = String.valueOf(e.getKey());
            String path = prefix.isEmpty() ? key : prefix + "." + key;
            if (!known.containsKey(key)) {
                unknown.add(path);
                continue;
            }
            Object subIn = e.getValue();
            Object subKnown = known.get(key);
            if (subIn instanceof Map<?, ?> mIn && subKnown instanceof Map<?, ?> mKnown && !mKnown.isEmpty()) {
                collectUnknownConfigKeys(mIn, mKnown, path, unknown);
            }
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> extractRawScopeMap() {
        String exported = api.burpSuite().exportProjectOptionsAsJson("target.scope");
        Map<String, Object> root = JsonCodec.parseObject(exported);
        if (root.get("target") instanceof Map<?, ?> targetMap) {
            if (targetMap.get("scope") instanceof Map<?, ?> scopeMap) {
                return (Map<String, Object>) scopeMap;
            }
        }
        if (root.get("scope") instanceof Map<?, ?> scopeMap) {
            return (Map<String, Object>) scopeMap;
        }
        return root;
    }

    private static List<Map<String, Object>> normalizeExportedScopeRules(Object rawList, boolean includeUrlAlias) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (!(rawList instanceof Collection<?> col)) return out;
        for (Object item : col) {
            if (!(item instanceof Map<?, ?> m)) continue;
            Map<String, Object> copy = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : m.entrySet()) {
                copy.put(String.valueOf(e.getKey()), e.getValue());
            }
            if (includeUrlAlias) {
                Object prefix = copy.get("prefix");
                if (prefix instanceof String ps && !ps.isBlank() && !copy.containsKey("url")) {
                    copy.put("url", ps);
                }
            } else {
                copy.remove("url");
            }
            out.add(copy);
        }
        return out;
    }

    private Map<String, Object> readLiveScope() {
        Map<String, Object> raw = extractRawScopeMap();
        boolean advancedMode = Boolean.TRUE.equals(raw.get("advanced_mode"));
        List<Map<String, Object>> include = normalizeExportedScopeRules(raw.get("include"), true);
        List<Map<String, Object>> exclude = normalizeExportedScopeRules(raw.get("exclude"), true);
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("advanced_mode", advancedMode);
        res.put("include", include);
        res.put("exclude", exclude);
        res.put("included_count", include.size());
        res.put("excluded_count", exclude.size());
        return res;
    }

    private static String validateScopeUrl(String rawUrl, String fieldName) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new IllegalArgumentException(fieldName + " entry URL/prefix must be non-empty");
        }
        String trimmed = rawUrl.trim();
        URI u = URI.create(trimmed);
        String scheme = u.getScheme();
        if (scheme == null || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))
            || u.getHost() == null || u.getHost().isBlank()) {
            throw new IllegalArgumentException(
                "Invalid " + fieldName + " URL/prefix ('" + trimmed + "'): expected http:// or https:// URL with host");
        }
        return trimmed;
    }

    private static List<Map<String, Object>> parseIncomingScopeEntries(Object rawList, String fieldName, boolean[] hasAdvanced) {
        if (!(rawList instanceof Collection<?> col)) {
            throw new IllegalArgumentException("'" + fieldName + "' must be an array");
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object item : col) {
            if (item instanceof String s) {
                String valid = validateScopeUrl(s, fieldName);
                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("enabled", Boolean.TRUE);
                entry.put("include_subdomains", Boolean.FALSE);
                entry.put("prefix", valid);
                out.add(entry);
            } else if (item instanceof Map<?, ?> m) {
                boolean enabled = Optional.ofNullable(
                    BridgeSupport.optionalBool(m.get("enabled"), fieldName + "[].enabled")).orElse(Boolean.TRUE);
                Object urlObj = m.containsKey("url") ? m.get("url")
                    : (m.containsKey("prefix") ? m.get("prefix") : m.get("rule"));
                if (urlObj != null) {
                    String valid = validateScopeUrl(BridgeSupport.optionalString(urlObj, fieldName + "[].url"), fieldName);
                    boolean subs = Optional.ofNullable(
                        BridgeSupport.optionalBool(m.get("include_subdomains"), fieldName + "[].include_subdomains"))
                        .orElse(Boolean.FALSE);
                    Map<String, Object> entry = new LinkedHashMap<>();
                    entry.put("enabled", enabled);
                    entry.put("include_subdomains", subs);
                    entry.put("prefix", valid);
                    out.add(entry);
                } else if (m.get("host") instanceof String hostRegex && !hostRegex.isBlank()) {
                    hasAdvanced[0] = true;
                    Map<String, Object> entry = new LinkedHashMap<>();
                    for (Map.Entry<?, ?> e : m.entrySet()) {
                        entry.put(String.valueOf(e.getKey()), e.getValue());
                    }
                    entry.put("enabled", enabled);
                    out.add(entry);
                } else {
                    throw new IllegalArgumentException(fieldName + " rule object must provide valid 'url', 'prefix', or 'host'");
                }
            } else {
                throw new IllegalArgumentException("Invalid entry in '" + fieldName + "': expected URL string or rule object");
            }
        }
        return out;
    }

    private Map<String, Object> replaceScope(Map<String, Object> body) {
        boolean hasInclude = body.containsKey("include");
        boolean hasExclude = body.containsKey("exclude");
        if (!hasInclude && !hasExclude) {
            throw new IllegalArgumentException("Request body must contain at least one of 'include' or 'exclude' array");
        }
        Boolean explicitAdvanced = body.containsKey("advanced_mode")
            ? BridgeSupport.optionalBool(body.get("advanced_mode"), "advanced_mode")
            : null;

        Map<String, Object> current = extractRawScopeMap();
        boolean[] hasAdvanced = { false };

        List<Map<String, Object>> nextInclude = hasInclude
            ? parseIncomingScopeEntries(body.get("include"), "include", hasAdvanced)
            : normalizeExportedScopeRules(current.get("include"), false);
        List<Map<String, Object>> nextExclude = hasExclude
            ? parseIncomingScopeEntries(body.get("exclude"), "exclude", hasAdvanced)
            : normalizeExportedScopeRules(current.get("exclude"), false);

        for (Map<String, Object> r : nextInclude) {
            if (!r.containsKey("prefix") && r.containsKey("host")) hasAdvanced[0] = true;
        }
        for (Map<String, Object> r : nextExclude) {
            if (!r.containsKey("prefix") && r.containsKey("host")) hasAdvanced[0] = true;
        }

        boolean nextAdvanced = explicitAdvanced != null ? explicitAdvanced : hasAdvanced[0];
        Map<String, Object> nextScope = new LinkedHashMap<>();
        nextScope.put("advanced_mode", nextAdvanced);
        nextScope.put("exclude", nextExclude);
        nextScope.put("include", nextInclude);

        api.burpSuite().importProjectOptionsFromJson(JsonCodec.stringify(Map.of("target", Map.of("scope", nextScope))));

        Map<String, Object> live = readLiveScope();
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("updated", true);
        res.putAll(live);
        return res;
    }

    private static boolean looksLikeBambdaManifest(String text) {
        boolean hasId = false, hasName = false, hasFn = false, hasLoc = false, hasSrc = false;
        for (String line : text.split("\\r?\\n")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("id:")) hasId = true;
            else if (trimmed.startsWith("name:")) hasName = true;
            else if (trimmed.startsWith("function:")) hasFn = true;
            else if (trimmed.startsWith("location:")) hasLoc = true;
            else if (trimmed.startsWith("source:")) hasSrc = true;
        }
        return hasId && hasName && hasFn && hasLoc && hasSrc;
    }

    private static String quoteYamlScalar(String val) {
        return "\"" + val.replace("\\", "\\\\").replace("\"", "\\\"").replace("\r", "").replace("\n", " ") + "\"";
    }

    private static String buildBambdaYamlDocument(
        String rawScript,
        String id,
        String name,
        String function,
        String location
    ) {
        if (looksLikeBambdaManifest(rawScript)) {
            return rawScript;
        }
        StringBuilder sb = new StringBuilder();
        sb.append("id: ").append(quoteYamlScalar(id)).append('\n');
        sb.append("name: ").append(quoteYamlScalar(name)).append('\n');
        sb.append("function: ").append(function.trim()).append('\n');
        sb.append("location: ").append(location.trim()).append('\n');
        sb.append("source: |+\n");
        String[] lines = rawScript.split("\\r?\\n", -1);
        for (String line : lines) {
            sb.append("  ").append(line).append('\n');
        }
        return sb.toString();
    }
}
