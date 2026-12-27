package com.burpmcp.bridge;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.burpsuite.ShutdownOptions;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.core.Registration;
import burp.api.montoya.http.HttpMode;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.RedirectionMode;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.execution.ExecutionStats;
import burp.api.montoya.http.execution.RequestEngineOptions;
import burp.api.montoya.http.execution.RequestExecution;
import burp.api.montoya.http.execution.RequestExecutionEngine;
import burp.api.montoya.http.execution.RequestResult;
import burp.api.montoya.http.execution.ResourcePool;
import burp.api.montoya.http.execution.Retention;
import burp.api.montoya.http.message.Cookie;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.scanner.ReportFormat;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.websocket.BinaryMessage;
import burp.api.montoya.websocket.TextMessage;
import burp.api.montoya.websocket.extension.ExtensionWebSocket;
import burp.api.montoya.websocket.extension.ExtensionWebSocketCreation;
import burp.api.montoya.websocket.extension.ExtensionWebSocketMessageHandler;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Exposes advanced Montoya 2026.7 capabilities:
 *  - Native HTTP/1.1 & HTTP/2 send (with Burp sessions/macros)
 *  - Native RequestExecutionEngine batch / race-condition engine
 *  - Cookie Jar inspection & mutation
 *  - SiteMap request/issue injection & Proxy history annotations
 *  - Active extension WebSockets (connect/send/receive/list/close)
 *  - Native Pro HTML/XML report generation, User Options, and clean shutdown
 */
public final class MontoyaPowerFeaturesManager {
    private static final int MAX_WS_MESSAGES = 500;
    private static final int MAX_BATCH_REQUESTS = 500;

    private static final class WsSession {
        final String id;
        final String target;
        final ExtensionWebSocket socket;
        final Registration registration;
        final String createdAt;
        final List<Map<String, Object>> messages = new CopyOnWriteArrayList<>();
        final AtomicInteger nextSeq = new AtomicInteger(1);
        volatile boolean open = true;
        volatile String closedAt;

        WsSession(String id, String target, ExtensionWebSocket socket, Registration registration) {
            this.id = id;
            this.target = target;
            this.socket = socket;
            this.registration = registration;
            this.createdAt = Instant.now().toString();
        }

        void record(String type, String direction, String payload, int byteLength) {
            Map<String, Object> msg = new LinkedHashMap<>();
            msg.put("seq", nextSeq.getAndIncrement());
            msg.put("timestamp", Instant.now().toString());
            msg.put("type", type);
            msg.put("direction", direction);
            msg.put("payload", payload);
            msg.put("byte_length", byteLength);
            messages.add(msg);
            while (messages.size() > MAX_WS_MESSAGES) {
                messages.remove(0);
            }
        }
    }

    private final MontoyaApi api;
    private final AtomicInteger nextWsId = new AtomicInteger(1);
    private final ConcurrentHashMap<String, WsSession> wsSessions = new ConcurrentHashMap<>();
    private final ScheduledExecutorService shutdownPool = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "burp-mcp-shutdown");
        t.setDaemon(true);
        return t;
    });

    public MontoyaPowerFeaturesManager(MontoyaApi api) {
        this.api = api;
    }

    public void shutdown() {
        for (WsSession s : wsSessions.values()) {
            try { s.open = false; s.socket.close(); } catch (Exception ignored) {}
            try { if (s.registration != null) s.registration.deregister(); } catch (Exception ignored) {}
        }
        wsSessions.clear();
        shutdownPool.shutdownNow();
    }

    // ── Block 1: Native Montoya HTTP & RequestExecutionEngine ───────────

    private static String str(Map<String, Object> body, String key) {
        return BridgeSupport.optionalString(body.get(key), key);
    }

    private static int intOr(Map<String, Object> body, String key, int fallback) {
        Integer v = BridgeSupport.optionalInt(body.get(key), key);
        return v != null ? v : fallback;
    }

    private static HttpMode parseHttpMode(Object raw) {
        if (raw == null || String.valueOf(raw).isBlank()) return HttpMode.AUTO;
        String s = String.valueOf(raw).trim().toUpperCase(Locale.ROOT);
        return switch (s) {
            case "AUTO" -> HttpMode.AUTO;
            case "HTTP_1", "HTTP1", "HTTP/1", "HTTP/1.1" -> HttpMode.HTTP_1;
            case "HTTP_2", "HTTP2", "HTTP/2" -> HttpMode.HTTP_2;
            case "HTTP_2_IGNORE_ALPN", "HTTP2_IGNORE_ALPN" -> HttpMode.HTTP_2_IGNORE_ALPN;
            default -> throw new IllegalArgumentException(
                "Invalid http_mode '" + raw + "' (expected AUTO, HTTP_1, HTTP_2, or HTTP_2_IGNORE_ALPN)");
        };
    }

    private static RedirectionMode parseRedirectionMode(Object raw) {
        if (raw == null || String.valueOf(raw).isBlank()) return RedirectionMode.NEVER;
        String s = String.valueOf(raw).trim().toUpperCase(Locale.ROOT);
        return switch (s) {
            case "ALWAYS" -> RedirectionMode.ALWAYS;
            case "NEVER" -> RedirectionMode.NEVER;
            case "SAME_HOST" -> RedirectionMode.SAME_HOST;
            case "IN_SCOPE" -> RedirectionMode.IN_SCOPE;
            default -> throw new IllegalArgumentException(
                "Invalid redirection_mode '" + raw + "' (expected NEVER, SAME_HOST, IN_SCOPE, or ALWAYS)");
        };
    }

    private static RequestOptions buildRequestOptions(Map<String, Object> body) {
        RequestOptions opts = RequestOptions.requestOptions()
            .withHttpMode(parseHttpMode(body.get("http_mode")))
            .withRedirectionMode(parseRedirectionMode(body.get("redirection_mode")));
        String connId = str(body, "connection_id");
        if (connId != null && !connId.isBlank()) {
            opts = opts.withConnectionId(connId.trim());
        }
        String sni = str(body, "sni");
        if (sni != null && !sni.isBlank()) {
            opts = opts.withServerNameIndicator(sni.trim());
        }
        Boolean verifyTls = BridgeSupport.optionalBool(body.get("verify_tls"), "verify_tls");
        if (Boolean.TRUE.equals(verifyTls)) {
            opts = opts.withUpstreamTLSVerification();
        }
        int timeoutMs = intOr(body, "response_timeout_ms", 0);
        if (timeoutMs > 0) {
            opts = opts.withResponseTimeout(timeoutMs);
        }
        return opts;
    }

    private HttpRequest buildHttpRequestFromMap(Map<String, Object> spec) {
        HttpService svc = BridgeSupport.resolveService(spec, null);
        return BridgeSupport.buildHttpRequest(spec, svc);
    }

    public Map<String, Object> httpSend(Map<String, Object> body) {
        HttpRequest req = buildHttpRequestFromMap(body);
        RequestOptions opts = buildRequestOptions(body);
        int maxBody = intOr(body, "max_body", 100_000);
        if (maxBody <= 0) maxBody = 100_000;

        long t0 = System.currentTimeMillis();
        HttpRequestResponse rr = api.http().sendRequest(req, opts);
        long elapsedMs = System.currentTimeMillis() - t0;

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sent_via", "montoya-http");
        out.put("http_mode", String.valueOf(parseHttpMode(body.get("http_mode"))));
        out.put("elapsed_ms", elapsedMs);
        out.put("host", req.httpService().host());
        out.put("port", req.httpService().port());
        out.put("protocol", req.httpService().secure() ? "https" : "http");
        out.put("request", BridgeSupport.serializeRequest(rr.request(), true, maxBody));
        out.put("response", rr.hasResponse() ? BridgeSupport.serializeResponse(rr.response(), true, maxBody) : Map.of());
        return out;
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> requestEngineSend(Map<String, Object> body) {
        Object rawReqs = body.get("requests");
        if (!(rawReqs instanceof List<?> reqList) || reqList.isEmpty()) {
            throw new IllegalArgumentException("'requests' must be a non-empty array of request specs.");
        }
        if (reqList.size() > MAX_BATCH_REQUESTS) {
            throw new IllegalArgumentException("Maximum " + MAX_BATCH_REQUESTS + " requests per batch.");
        }

        int concurrentLimit = intOr(body, "concurrent_limit", 0);
        if (concurrentLimit <= 0) concurrentLimit = Math.min(20, reqList.size());
        int throttleMs = intOr(body, "throttle_ms", 0);
        int maxRetries = intOr(body, "max_retries", 0);
        int timeoutMs = intOr(body, "timeout_ms", 60_000);
        if (timeoutMs <= 0) timeoutMs = 60_000;
        int rawMaxBody = intOr(body, "max_body", 16_384);
        final int effectiveMaxBody = rawMaxBody > 0 ? rawMaxBody : 16_384;
        boolean includeBody = !Boolean.FALSE.equals(BridgeSupport.optionalBool(body.get("include_body"), "include_body"));

        ResourcePool pool = ResourcePool.resourcePool()
            .withConcurrentRequestLimit(Math.max(1, Math.min(100, concurrentLimit)));
        if (throttleMs > 0) {
            pool = pool.withThrottle(Duration.ofMillis(throttleMs));
        }
        if (maxRetries > 0) {
            pool = pool.withMaxRetries(Math.min(5, maxRetries));
        }

        String poolName = str(body, "name");
        RequestEngineOptions engineOpts = RequestEngineOptions.requestEngineOptions()
            .withName((poolName != null && !poolName.isBlank()) ? poolName.trim() : "burp-mcp-engine")
            .withResourcePool(pool);

        RequestExecutionEngine engine = api.http().createRequestEngine(engineOpts);
        for (int i = 0; i < reqList.size(); i++) {
            Object item = reqList.get(i);
            if (!(item instanceof Map<?, ?> mapItem)) {
                throw new IllegalArgumentException("requests[" + i + "] must be an object.");
            }
            Map<String, Object> spec = (Map<String, Object>) mapItem;
            HttpRequest req = buildHttpRequestFromMap(spec);
            String label = str(spec, "label");
            if (label != null && !label.isBlank()) {
                engine.queue(req, label.trim());
            } else {
                engine.queue(req, "req-" + (i + 1));
            }
        }

        List<Map<String, Object>> results = new CopyOnWriteArrayList<>();
        long t0 = System.currentTimeMillis();
        RequestExecution exec = engine.sendAll((RequestResult result, RequestExecution ignored) -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("label", result.label());
            row.put("status", result.status() != null ? result.status().name() : "UNKNOWN");
            HttpRequestResponse rr = result.requestResponse();
            if (rr != null && rr.hasResponse()) {
                HttpResponse resp = rr.response();
                row.put("status_code", (int) resp.statusCode());
                row.put("body_size", resp.body() != null ? resp.body().length() : 0);
                row.put("http_version", rr.request() != null ? rr.request().httpVersion() : "");
                if (includeBody) {
                    row.put("response", BridgeSupport.serializeResponse(resp, true, effectiveMaxBody));
                }
            } else {
                row.put("status_code", 0);
                row.put("body_size", 0);
            }
            results.add(row);
            return Retention.DROP;
        }, Duration.ofMillis(timeoutMs));

        exec.lifetime().awaitCompletion();
        long elapsedMs = System.currentTimeMillis() - t0;
        ExecutionStats stats = exec.stats();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("engine", "montoya-request-execution-engine");
        out.put("concurrent_limit", concurrentLimit);
        out.put("elapsed_ms", elapsedMs);
        out.put("stats", Map.of(
            "requested", stats.requested(),
            "completed", stats.completed(),
            "failed", stats.failed(),
            "in_flight", stats.inFlight(),
            "pending", stats.pending(),
            "engine_elapsed_ms", stats.elapsed() != null ? stats.elapsed().toMillis() : elapsedMs
        ));
        out.put("results", results);
        return out;
    }

    // ── Block 2: Cookie Jar, SiteMap Injection & Proxy Annotations ──────

    public Map<String, Object> listCookies(String domainFilter) {
        String filter = domainFilter == null ? "" : domainFilter.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (Cookie c : api.http().cookieJar().cookies()) {
            String dom = c.domain() != null ? c.domain() : "";
            if (!filter.isEmpty() && !dom.toLowerCase(Locale.ROOT).contains(filter)) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", c.name());
            row.put("value", c.value());
            row.put("domain", dom);
            row.put("path", c.path());
            row.put("expiration", c.expiration().map(ZonedDateTime::toString).orElse(null));
            items.add(row);
        }
        return Map.of("count", items.size(), "cookies", items);
    }

    public Map<String, Object> setCookie(Map<String, Object> body) {
        String name = str(body, "name");
        String value = str(body, "value");
        String domain = str(body, "domain");
        String path = str(body, "path");
        String expStr = str(body, "expiration");
        if (name == null || name.isBlank()) throw new IllegalArgumentException("'name' is required.");
        if (value == null) throw new IllegalArgumentException("'value' is required.");
        if (domain == null || domain.isBlank()) throw new IllegalArgumentException("'domain' is required.");
        if (path == null || path.isBlank()) path = "/";
        ZonedDateTime exp = null;
        if (expStr != null && !expStr.isBlank()) {
            exp = ZonedDateTime.parse(expStr.trim());
        }
        api.http().cookieJar().setCookie(name.trim(), value, path.trim(), domain.trim(), exp);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("updated", true);
        out.put("name", name.trim());
        out.put("domain", domain.trim());
        out.put("path", path.trim());
        out.put("expiration", exp != null ? exp.toString() : null);
        return out;
    }

    private static HighlightColor parseHighlightColor(Object raw) {
        if (raw == null || String.valueOf(raw).isBlank()) return null;
        String s = String.valueOf(raw).trim().toUpperCase(Locale.ROOT);
        try {
            return HighlightColor.valueOf(s);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(
                "Invalid highlight color '" + raw + "' (valid: NONE, RED, ORANGE, YELLOW, GREEN, CYAN, BLUE, PINK, MAGENTA, GRAY)");
        }
    }

    public Map<String, Object> addSiteMapItem(Map<String, Object> body) {
        HttpService svc = BridgeSupport.resolveService(body, null);
        HttpRequest req = BridgeSupport.buildHttpRequest(body, svc);
        String rawResp = str(body, "raw_response");
        if (rawResp == null) rawResp = str(body, "response");
        HttpResponse resp = (rawResp != null && !rawResp.isBlank()) ? HttpResponse.httpResponse(rawResp) : null;
        HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(req, resp);
        String notes = str(body, "notes");
        HighlightColor color = parseHighlightColor(body.get("highlight"));
        if (notes != null) rr.annotations().setNotes(notes);
        if (color != null) rr.annotations().setHighlightColor(color);
        api.siteMap().add(rr);
        return Map.of(
            "added", true,
            "url", req.url(),
            "host", svc.host(),
            "has_response", resp != null
        );
    }

    private static AuditIssueSeverity parseSeverity(Object raw) {
        if (raw == null || String.valueOf(raw).isBlank()) return AuditIssueSeverity.INFORMATION;
        String s = String.valueOf(raw).trim().toUpperCase(Locale.ROOT);
        if ("INFO".equals(s)) s = "INFORMATION";
        try {
            return AuditIssueSeverity.valueOf(s);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(
                "Invalid severity '" + raw + "' (valid: HIGH, MEDIUM, LOW, INFORMATION, FALSE_POSITIVE)");
        }
    }

    private static AuditIssueConfidence parseConfidence(Object raw) {
        if (raw == null || String.valueOf(raw).isBlank()) return AuditIssueConfidence.TENTATIVE;
        String s = String.valueOf(raw).trim().toUpperCase(Locale.ROOT);
        try {
            return AuditIssueConfidence.valueOf(s);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(
                "Invalid confidence '" + raw + "' (valid: CERTAIN, FIRM, TENTATIVE)");
        }
    }

    public Map<String, Object> addScannerIssue(Map<String, Object> body) {
        String name = str(body, "name");
        String baseUrl = str(body, "base_url");
        if (baseUrl == null || baseUrl.isBlank()) baseUrl = str(body, "url");
        if (name == null || name.isBlank()) throw new IllegalArgumentException("'name' is required.");
        if (baseUrl == null || baseUrl.isBlank()) throw new IllegalArgumentException("'base_url' is required.");

        String detail = str(body, "detail");
        String remediation = str(body, "remediation");
        String background = str(body, "background");
        String remBackground = str(body, "remediation_background");
        AuditIssueSeverity severity = parseSeverity(body.get("severity"));
        AuditIssueConfidence confidence = parseConfidence(body.get("confidence"));

        List<HttpRequestResponse> rrList = new ArrayList<>();
        String rawReq = str(body, "raw_request");
        if (rawReq != null && !rawReq.isBlank()) {
            Map<String, Object> reqSpec = new LinkedHashMap<>();
            reqSpec.put("url", baseUrl);
            reqSpec.put("raw", rawReq);
            HttpService svc = BridgeSupport.resolveService(reqSpec, null);
            HttpRequest req = HttpRequest.httpRequest(svc, rawReq);
            String rawResp = str(body, "raw_response");
            HttpResponse resp = (rawResp != null && !rawResp.isBlank()) ? HttpResponse.httpResponse(rawResp) : null;
            rrList.add(HttpRequestResponse.httpRequestResponse(req, resp));
        }

        AuditIssue issue = AuditIssue.auditIssue(
            name.trim(),
            detail != null ? detail : "",
            remediation != null ? remediation : "",
            baseUrl.trim(),
            severity,
            confidence,
            background != null ? background : "",
            remBackground != null ? remBackground : "",
            severity,
            rrList
        );
        api.siteMap().add(issue);
        return Map.of(
            "added", true,
            "name", issue.name(),
            "base_url", issue.baseUrl(),
            "severity", issue.severity().name().toLowerCase(Locale.ROOT),
            "confidence", issue.confidence().name().toLowerCase(Locale.ROOT)
        );
    }

    public Map<String, Object> annotateProxyItem(int targetId, Map<String, Object> body) {
        if (targetId < 1) throw new IllegalArgumentException("id must be a positive integer >= 1");
        List<ProxyHttpRequestResponse> raw = api.proxy().history();
        ProxyHttpRequestResponse match = null;
        for (ProxyHttpRequestResponse item : raw) {
            if (item.id() == targetId) { match = item; break; }
        }
        if (match == null && targetId >= 1 && targetId <= raw.size()) {
            match = raw.get(targetId - 1);
        }
        if (match == null) {
            return null;
        }
        String notes = str(body, "notes");
        if (notes == null) notes = str(body, "comment");
        HighlightColor color = parseHighlightColor(body.get("highlight"));
        if (notes == null && color == null) {
            throw new IllegalArgumentException("Provide at least one of 'notes' (or 'comment') or 'highlight'.");
        }
        if (notes != null) match.annotations().setNotes(notes);
        if (color != null) match.annotations().setHighlightColor(color);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("updated", true);
        out.put("id", targetId);
        out.put("notes", match.annotations().notes());
        out.put("highlight", match.annotations().highlightColor().name());
        return out;
    }

    // ── Block 3: Active Extension WebSockets ────────────────────────────

    public Map<String, Object> wsConnect(Map<String, Object> body) {
        HttpService svc = BridgeSupport.resolveService(body, null);
        String rawUpgrade = str(body, "raw_request");
        String path = str(body, "path");
        ExtensionWebSocketCreation creation;
        String targetDesc;
        if (rawUpgrade != null && !rawUpgrade.isBlank()) {
            HttpRequest upgradeReq = HttpRequest.httpRequest(svc, rawUpgrade);
            creation = api.websockets().createWebSocket(upgradeReq);
            targetDesc = upgradeReq.url();
        } else {
            if (path == null || path.isBlank()) path = "/";
            if (!path.startsWith("/")) path = "/" + path;
            creation = api.websockets().createWebSocket(svc, path);
            targetDesc = (svc.secure() ? "wss://" : "ws://") + svc.host() + ":" + svc.port() + path;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", creation.status() != null ? creation.status().name() : "UNKNOWN");
        out.put("target", targetDesc);
        creation.upgradeResponse().ifPresent(r ->
            out.put("upgrade_response", BridgeSupport.serializeResponse(r, true, 16_384)));

        if (creation.webSocket().isEmpty()) {
            out.put("connected", false);
            return out;
        }

        ExtensionWebSocket ws = creation.webSocket().get();
        String id = "ws-" + nextWsId.getAndIncrement();
        WsSession[] holder = new WsSession[1];
        Registration reg = ws.registerMessageHandler(new ExtensionWebSocketMessageHandler() {
            @Override
            public void textMessageReceived(TextMessage textMessage) {
                if (holder[0] != null) {
                    String payload = textMessage.payload() != null ? textMessage.payload() : "";
                    holder[0].record("text", String.valueOf(textMessage.direction()), payload, payload.length());
                }
            }

            @Override
            public void binaryMessageReceived(BinaryMessage binaryMessage) {
                if (holder[0] != null) {
                    ByteArray bytes = binaryMessage.payload();
                    byte[] raw = bytes != null ? bytes.getBytes() : new byte[0];
                    String b64 = Base64.getEncoder().encodeToString(raw);
                    holder[0].record("binary_base64", String.valueOf(binaryMessage.direction()), b64, raw.length);
                }
            }

            @Override
            public void onClose() {
                if (holder[0] != null) {
                    holder[0].open = false;
                    holder[0].closedAt = Instant.now().toString();
                }
            }
        });
        WsSession session = new WsSession(id, targetDesc, ws, reg);
        holder[0] = session;
        wsSessions.put(id, session);

        out.put("connected", true);
        out.put("session_id", id);
        return out;
    }

    public Map<String, Object> wsSend(String sessionId, Map<String, Object> body) {
        WsSession session = wsSessions.get(sessionId);
        if (session == null) return null;
        if (!session.open) {
            throw new IllegalStateException("WebSocket session '" + sessionId + "' is already closed.");
        }
        String text = str(body, "text");
        String b64 = str(body, "binary_base64");
        if (text != null) {
            session.socket.sendTextMessage(text);
            session.record("text", "CLIENT_TO_SERVER", text, text.length());
            return Map.of("sent", true, "session_id", sessionId, "type", "text", "byte_length", text.length());
        }
        if (b64 != null) {
            byte[] decoded = Base64.getDecoder().decode(b64);
            session.socket.sendBinaryMessage(ByteArray.byteArray(decoded));
            session.record("binary_base64", "CLIENT_TO_SERVER", b64, decoded.length);
            return Map.of("sent", true, "session_id", sessionId, "type", "binary_base64", "byte_length", decoded.length);
        }
        throw new IllegalArgumentException("Provide either 'text' or 'binary_base64'.");
    }

    public Map<String, Object> wsMessages(String sessionId, int sinceSeq, int limit, boolean clear) {
        WsSession session = wsSessions.get(sessionId);
        if (session == null) return null;
        if (limit <= 0) limit = 100;
        List<Map<String, Object>> snapshot = new ArrayList<>(session.messages);
        List<Map<String, Object>> filtered = new ArrayList<>();
        for (Map<String, Object> m : snapshot) {
            int seq = ((Number) m.get("seq")).intValue();
            if (seq > sinceSeq) {
                filtered.add(m);
                if (filtered.size() >= limit) break;
            }
        }
        if (clear) {
            session.messages.clear();
        }
        return Map.of(
            "session_id", sessionId,
            "open", session.open,
            "total_buffered", snapshot.size(),
            "returned", filtered.size(),
            "messages", filtered
        );
    }

    public Map<String, Object> wsList() {
        List<Map<String, Object>> items = new ArrayList<>();
        for (WsSession s : wsSessions.values()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("session_id", s.id);
            row.put("target", s.target);
            row.put("open", s.open);
            row.put("created_at", s.createdAt);
            row.put("closed_at", s.closedAt);
            row.put("message_count", s.messages.size());
            items.add(row);
        }
        return Map.of("count", items.size(), "sessions", items);
    }

    public Map<String, Object> wsClose(String sessionId) {
        WsSession session = wsSessions.remove(sessionId);
        if (session == null) return null;
        session.open = false;
        session.closedAt = Instant.now().toString();
        try { session.socket.close(); } catch (Exception ignored) {}
        try { if (session.registration != null) session.registration.deregister(); } catch (Exception ignored) {}
        return Map.of("closed", true, "session_id", sessionId);
    }

    // ── Block 4: Native Report (HTML/XML), User Options & Shutdown ──────

    public Map<String, Object> generateNativeReport(Map<String, Object> body) throws Exception {
        String outputPath = str(body, "output_path");
        if (outputPath == null || outputPath.isBlank()) {
            throw new IllegalArgumentException("'output_path' is required.");
        }
        String fmtStr = str(body, "format");
        ReportFormat format = (fmtStr != null && "xml".equalsIgnoreCase(fmtStr.trim()))
            ? ReportFormat.XML
            : ReportFormat.HTML;
        String hostFilter = str(body, "host");
        String filter = hostFilter == null ? "" : hostFilter.trim().toLowerCase(Locale.ROOT);

        List<AuditIssue> issues = new ArrayList<>();
        for (AuditIssue issue : api.siteMap().issues()) {
            if (!filter.isEmpty()) {
                String origin = issue.baseUrl() != null ? issue.baseUrl().toLowerCase(Locale.ROOT) : "";
                String host = issue.httpService() != null ? issue.httpService().host().toLowerCase(Locale.ROOT) : "";
                if (!origin.contains(filter) && !host.contains(filter)) continue;
            }
            issues.add(issue);
        }

        Path dest = Path.of(outputPath.trim()).toAbsolutePath().normalize();
        if (dest.getParent() != null) {
            Files.createDirectories(dest.getParent());
        }
        api.scanner().generateReport(issues, format, dest);
        long size = Files.exists(dest) ? Files.size(dest) : 0L;
        return Map.of(
            "generated", true,
            "output_path", dest.toString(),
            "format", format.name().toLowerCase(Locale.ROOT),
            "issue_count", issues.size(),
            "bytes_written", size
        );
    }

    public Object getUserOptions() {
        return JsonCodec.parse(api.burpSuite().exportUserOptionsAsJson());
    }

    public Map<String, Object> updateUserOptions(String rawJson) {
        Map<String, Object> parsed = JsonCodec.parseStrictObject(rawJson);
        if (parsed.isEmpty()) {
            throw new IllegalArgumentException("User options body must be a non-empty JSON object.");
        }
        api.burpSuite().importUserOptionsFromJson(rawJson);
        return Map.of("updated", true, "keys_applied", new ArrayList<>(parsed.keySet()));
    }

    public Map<String, Object> scheduleShutdown(Map<String, Object> body) {
        boolean promptUser = Boolean.TRUE.equals(BridgeSupport.optionalBool(body.get("prompt_user"), "prompt_user"));
        shutdownPool.schedule(() -> {
            try {
                if (promptUser) {
                    api.burpSuite().shutdown(ShutdownOptions.PROMPT_USER);
                } else {
                    api.burpSuite().shutdown();
                }
            } catch (Exception ignored) {}
        }, 250, TimeUnit.MILLISECONDS);
        return Map.of("shutting_down", true, "prompt_user", promptUser);
    }
}
