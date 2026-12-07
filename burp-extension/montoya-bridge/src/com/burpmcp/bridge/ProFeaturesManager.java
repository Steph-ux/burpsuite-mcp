package com.burpmcp.bridge;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.collaborator.*;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.Crawl;
import burp.api.montoya.scanner.CrawlConfiguration;
import burp.api.montoya.scanner.ScanTask;
import burp.api.montoya.scanner.audit.Audit;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueDefinition;

import java.net.URI;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Manages Burp Suite Pro scanner tasks (crawl + active/passive audit), issue
 * definitions, and Burp Collaborator OAST client interactions via Montoya.
 */
public final class ProFeaturesManager {
    private static final long CRAWL_IDLE_UNKNOWN_MS = 3_000L;

    private static final class ScanTaskRecord {
        final String id;
        final String kind; // "crawl" | "active_audit" | "passive_audit" | "crawl_and_audit"
        final List<String> urls;
        final Set<String> targetOrigins;
        final List<String> excludedPrefixes;
        final boolean persistentScopeModified;
        final Set<String> baselineSiteMapKeys;
        final String createdAt;
        final long startedAtMs;
        volatile Crawl crawl;
        volatile Audit audit;
        volatile boolean stopped;
        volatile int lastSitemapDelta;
        volatile int lastNativeCrawlReqs;
        volatile long lastProgressAtMs;
        final Set<String> fedKeys = ConcurrentHashMap.newKeySet();

        ScanTaskRecord(String id, String kind, List<String> urls,
                       Set<String> targetOrigins, List<String> excludedPrefixes,
                       boolean persistentScopeModified, Set<String> baselineSiteMapKeys) {
            this.id = id;
            this.kind = kind;
            this.urls = urls;
            this.targetOrigins = targetOrigins;
            this.excludedPrefixes = excludedPrefixes;
            this.persistentScopeModified = persistentScopeModified;
            this.baselineSiteMapKeys = baselineSiteMapKeys;
            this.createdAt = Instant.now().toString();
            this.startedAtMs = System.currentTimeMillis();
            this.lastProgressAtMs = this.startedAtMs;
        }
    }

    private record StatusProbe(String message, boolean implemented, String error) {}

    private record SiteMapProgress(
        int deltaRequests,
        int totalMatchingRequests,
        Set<String> deltaUrls,
        Set<String> totalUrls
    ) {}

    private final MontoyaApi api;
    private final AtomicInteger nextScanId = new AtomicInteger(1);
    private final ConcurrentHashMap<String, ScanTaskRecord> scans = new ConcurrentHashMap<>();
    private final ScheduledExecutorService feederPool = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "burp-mcp-crawl-feeder");
        t.setDaemon(true);
        return t;
    });
    private volatile CollaboratorClient collabClient;

    public ProFeaturesManager(MontoyaApi api) {
        this.api = api;
    }

    public boolean isProfessional() {
        return api.burpSuite().version().edition() == BurpSuiteEdition.PROFESSIONAL;
    }

    public void shutdown() {
        feederPool.shutdownNow();
    }

    // ── Scanner & Crawl ──────────────────────────────────────

    @SuppressWarnings("unchecked")
    public Map<String, Object> startScan(Map<String, Object> body) {
        List<String> urls = new ArrayList<>();
        Object rawUrls = body.get("urls");
        if (rawUrls instanceof Collection<?> col) {
            for (Object o : col) {
                if (o != null && !String.valueOf(o).isBlank()) urls.add(String.valueOf(o).trim());
            }
        }
        List<Object> captured = body.get("captured_requests") instanceof List<?> list
            ? (List<Object>) list
            : Collections.emptyList();

        if (urls.isEmpty() && captured.isEmpty()) {
            throw new IllegalArgumentException("At least one URL or captured request is required");
        }
        for (String u : urls) {
            try {
                URI parsed = URI.create(u);
                String sch = parsed.getScheme();
                if (sch == null || (!"http".equalsIgnoreCase(sch) && !"https".equalsIgnoreCase(sch))
                    || parsed.getHost() == null || parsed.getHost().isBlank()) {
                    throw new IllegalArgumentException("Invalid target URL: " + u);
                }
            } catch (IllegalArgumentException iae) {
                throw iae;
            } catch (Exception ex) {
                throw new IllegalArgumentException("Invalid target URL: " + u);
            }
        }
        if (body.containsKey("captured_requests") && !(body.get("captured_requests") instanceof List<?>)) {
            throw new IllegalArgumentException("'captured_requests' must be an array");
        }

        // Persistent Burp target.scope mutation is strictly opt-in (apply_scope=true);
        // default false keeps scan include/exclude rules scoped to this scan task only.
        boolean applyScope = Boolean.TRUE.equals(
            BridgeSupport.optionalBool(body.get("apply_scope"), "apply_scope"));
        List<String> excludedPrefixes = extractScopeStringList(
            body.get("scope") instanceof Map<?, ?> sm ? sm.get("exclude") : null);
        if (applyScope && body.get("scope") instanceof Map<?, ?> scopeMap) {
            applyScopeList(scopeMap.get("include"), true);
            applyScopeList(scopeMap.get("exclude"), false);
        }

        Object scanConfigs = body.get("scan_configurations");
        String scanMode = BridgeSupport.optionalString(body.get("scan_mode"), "scan_mode");
        boolean crawlOnly = (scanConfigs instanceof Collection<?> col && col.isEmpty() && captured.isEmpty() && scanMode == null)
            || "crawl".equalsIgnoreCase(scanMode);
        boolean passiveOnly = "passive_audit".equalsIgnoreCase(scanMode) || !captured.isEmpty();

        String id = String.valueOf(nextScanId.getAndIncrement());
        Set<String> origins = extractTargetOrigins(urls);
        if (!captured.isEmpty()) {
            List<String> capUrls = new ArrayList<>();
            for (Object itemObj : captured) {
                if (!(itemObj instanceof Map<?, ?> m)) {
                    throw new IllegalArgumentException("Each captured_requests item must be an object");
                }
                String reqRaw = BridgeSupport.optionalString(m.get("request"), "captured_requests[].request");
                if (reqRaw == null || reqRaw.isBlank()) {
                    throw new IllegalArgumentException("Each captured_requests item requires non-empty 'request'");
                }
                String u = BridgeSupport.optionalString(m.get("url"), "captured_requests[].url");
                String effectiveUrl = (u != null && !u.isBlank()) ? u.trim() : (urls.isEmpty() ? "" : urls.get(0));
                if (effectiveUrl.isBlank()) {
                    throw new IllegalArgumentException("captured_requests[] requires 'url' or top-level 'urls'");
                }
                URI parsedCap = URI.create(effectiveUrl);
                if (parsedCap.getHost() == null || parsedCap.getHost().isBlank()) {
                    throw new IllegalArgumentException("Invalid URL in captured_requests[]: " + effectiveUrl);
                }
                if (u != null && !u.isBlank()) capUrls.add(u.trim());
            }
            origins.addAll(extractTargetOrigins(capUrls));
            if (urls.isEmpty()) urls.addAll(capUrls);
        }
        Set<String> baselineKeys = snapshotTargetSiteMapKeys(origins);

        if (crawlOnly) {
            Crawl crawl = api.scanner().startCrawl(CrawlConfiguration.crawlConfiguration(urls.toArray(String[]::new)));
            ScanTaskRecord rec = new ScanTaskRecord(id, "crawl", urls, origins, excludedPrefixes, applyScope, baselineKeys);
            rec.crawl = crawl;
            scans.put(id, rec);
            return buildScanSummary(rec);
        }

        BuiltInAuditConfiguration auditCfg = passiveOnly
            ? BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS
            : BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS;

        Audit audit = api.scanner().startAudit(AuditConfiguration.auditConfiguration(auditCfg));
        String kind = passiveOnly
            ? "passive_audit"
            : ("active_audit".equalsIgnoreCase(scanMode) ? "active_audit" : "crawl_and_audit");
        ScanTaskRecord rec = new ScanTaskRecord(id, kind, urls, origins, excludedPrefixes, applyScope, baselineKeys);
        rec.audit = audit;

        if (!captured.isEmpty()) {
            for (Object itemObj : captured) {
                if (!(itemObj instanceof Map<?, ?> m)) continue;
                String itemUrl = Optional.ofNullable(BridgeSupport.optionalString(m.get("url"), "url")).orElse(urls.isEmpty() ? "" : urls.get(0));
                String reqStr = decodeRawOrBase64(BridgeSupport.optionalString(m.get("request"), "request"));
                String respStr = decodeRawOrBase64(BridgeSupport.optionalString(m.get("response"), "response"));
                if (reqStr != null && !reqStr.isEmpty()) {
                    URI u = URI.create(itemUrl);
                    boolean secure = "https".equalsIgnoreCase(u.getScheme());
                    int port = u.getPort() > 0 ? u.getPort() : (secure ? 443 : 80);
                    HttpService svc = HttpService.httpService(u.getHost(), port, secure);
                    HttpRequest req = HttpRequest.httpRequest(svc, reqStr);
                    HttpResponse resp = (respStr != null && !respStr.isEmpty()) ? HttpResponse.httpResponse(respStr) : HttpResponse.httpResponse("");
                    audit.addRequestResponse(HttpRequestResponse.httpRequestResponse(req, resp));
                }
            }
        } else {
            for (String u : urls) {
                feedUrl(rec, u);
            }
            feedMatchingSiteMapItems(rec);
            if ("crawl_and_audit".equals(kind)) {
                rec.crawl = api.scanner().startCrawl(CrawlConfiguration.crawlConfiguration(urls.toArray(String[]::new)));
                scheduleCrawlToAuditBridge(rec);
            }
        }

        scans.put(id, rec);
        return buildScanSummary(rec);
    }

    private static List<String> extractScopeStringList(Object listObj) {
        List<String> out = new ArrayList<>();
        if (!(listObj instanceof Collection<?> col)) return out;
        for (Object item : col) {
            String u = null;
            if (item instanceof Map<?, ?> m) {
                u = BridgeSupport.asString(m.get("rule"));
                if (u == null) u = BridgeSupport.asString(m.get("url"));
            } else if (item != null) {
                u = String.valueOf(item);
            }
            if (u != null && !u.isBlank()) out.add(u.trim());
        }
        return out;
    }

    private static boolean isExcludedByTask(ScanTaskRecord rec, String url) {
        if (url == null || url.isEmpty() || rec.excludedPrefixes.isEmpty()) return false;
        for (String prefix : rec.excludedPrefixes) {
            if (url.startsWith(prefix)) return true;
        }
        return false;
    }

    private void feedUrl(ScanTaskRecord rec, String u) {
        if (rec.audit == null || u == null || u.isEmpty() || isExcludedByTask(rec, u)) return;
        String key = "SEED " + u;
        if (rec.fedKeys.add(key)) {
            try {
                rec.audit.addRequest(HttpRequest.httpRequestFromUrl(u));
            } catch (Exception e) {
                api.logging().logToError("[MontoyaBridge] Failed to queue seed URL " + u + ": " + e.getMessage());
            }
        }
    }

    private void feedMatchingSiteMapItems(ScanTaskRecord rec) {
        if (rec.audit == null) return;
        for (HttpRequestResponse item : api.siteMap().requestResponses()) {
            if (rec.stopped) return;
            HttpRequest req = item.request();
            HttpService svc = item.httpService();
            if (req == null || svc == null || !matchesTargetOrigin(svc, rec.targetOrigins)) continue;
            if (isExcludedByTask(rec, req.url())) continue;
            String key = siteMapEntryKey(item);
            if (rec.fedKeys.add(key)) {
                try {
                    if (item.hasResponse() && item.response() != null) {
                        rec.audit.addRequestResponse(item);
                    } else {
                        rec.audit.addRequest(req);
                    }
                } catch (Exception ignored) {}
            }
        }
    }

    private void scheduleCrawlToAuditBridge(ScanTaskRecord rec) {
        final int[] ticks = {0};
        feederPool.scheduleAtFixedRate(() -> {
            try {
                if (rec.stopped || ticks[0]++ > 120) { // up to 10 minutes
                    return;
                }
                feedMatchingSiteMapItems(rec);
            } catch (Exception ignored) {}
        }, 3, 5, TimeUnit.SECONDS);
    }

    private static String normalizeOrigin(String scheme, String host, int port) {
        if (host == null || host.isBlank()) return "";
        String s = (scheme == null || scheme.isBlank()) ? "http" : scheme.toLowerCase(Locale.ROOT);
        int p = port > 0 ? port : ("https".equals(s) ? 443 : 80);
        return s + "://" + host.toLowerCase(Locale.ROOT) + ":" + p;
    }

    private static Set<String> extractTargetOrigins(List<String> urls) {
        Set<String> origins = new HashSet<>();
        for (String u : urls) {
            try {
                URI uri = URI.create(u);
                if (uri.getHost() != null) {
                    origins.add(normalizeOrigin(uri.getScheme(), uri.getHost(), uri.getPort()));
                }
            } catch (Exception ignored) {}
        }
        return origins;
    }

    private static String serviceOrigin(HttpService svc) {
        return svc == null ? "" : normalizeOrigin(svc.secure() ? "https" : "http", svc.host(), svc.port());
    }

    private static boolean matchesTargetOrigin(HttpService svc, Set<String> origins) {
        return svc != null && origins.contains(serviceOrigin(svc));
    }

    private static String siteMapEntryKey(HttpRequestResponse item) {
        HttpRequest req = item.request();
        String method = req != null ? req.method() : "GET";
        String url = req != null && req.url() != null ? req.url() : "";
        return method + " " + url;
    }

    private Set<String> snapshotTargetSiteMapKeys(Set<String> origins) {
        Set<String> keys = new HashSet<>();
        for (HttpRequestResponse item : api.siteMap().requestResponses()) {
            if (matchesTargetOrigin(item.httpService(), origins)) {
                keys.add(siteMapEntryKey(item));
            }
        }
        return keys;
    }

    private SiteMapProgress measureSiteMapProgress(ScanTaskRecord rec) {
        int deltaReqs = 0;
        int totalMatching = 0;
        Set<String> deltaUrls = new LinkedHashSet<>();
        Set<String> totalUrls = new LinkedHashSet<>();

        for (HttpRequestResponse item : api.siteMap().requestResponses()) {
            if (!matchesTargetOrigin(item.httpService(), rec.targetOrigins)) continue;
            totalMatching++;
            String url = item.request() != null && item.request().url() != null ? item.request().url() : "";
            if (!url.isEmpty()) totalUrls.add(url);
            String key = siteMapEntryKey(item);
            if (!rec.baselineSiteMapKeys.contains(key)) {
                deltaReqs++;
                if (!url.isEmpty()) deltaUrls.add(url);
            }
        }

        synchronized (rec) {
            if (deltaReqs > rec.lastSitemapDelta) {
                rec.lastSitemapDelta = deltaReqs;
                rec.lastProgressAtMs = System.currentTimeMillis();
            }
        }
        return new SiteMapProgress(deltaReqs, totalMatching, deltaUrls, totalUrls);
    }

    private void applyScopeList(Object listObj, boolean include) {
        if (!(listObj instanceof Collection<?> col)) return;
        for (Object item : col) {
            String u = null;
            if (item instanceof Map<?, ?> m) {
                u = BridgeSupport.asString(m.get("rule"));
                if (u == null) u = BridgeSupport.asString(m.get("url"));
            } else if (item != null) {
                u = String.valueOf(item);
            }
            if (u != null && !u.isBlank()) {
                try {
                    if (include) api.scope().includeInScope(u);
                    else api.scope().excludeFromScope(u);
                } catch (Exception ignored) {}
            }
        }
    }

    private static String decodeRawOrBase64(String input) {
        if (input == null || input.isBlank()) return input;
        String trimmed = input.trim();
        if (trimmed.startsWith("GET ") || trimmed.startsWith("POST ") || trimmed.startsWith("PUT ")
            || trimmed.startsWith("DELETE ") || trimmed.startsWith("HEAD ") || trimmed.startsWith("OPTIONS ")
            || trimmed.startsWith("PATCH ") || trimmed.startsWith("HTTP/")) {
            return input;
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(trimmed);
            return new String(decoded, java.nio.charset.StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ignored) {
            return input;
        }
    }

    public List<Map<String, Object>> listScans() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (ScanTaskRecord rec : scans.values()) {
            out.add(buildScanSummary(rec));
        }
        return out;
    }

    public Map<String, Object> getScan(String id) {
        return getScan(id, false, false);
    }

    public Map<String, Object> getScan(String id, boolean includeEvents, boolean fullDetail) {
        ScanTaskRecord rec = scans.get(id);
        if (rec == null) return null;
        return buildScanDetail(rec, includeEvents, fullDetail);
    }

    public boolean stopScan(String id) {
        ScanTaskRecord rec = scans.get(id);
        if (rec == null) return false;
        rec.stopped = true;
        if (rec.crawl != null) {
            try { rec.crawl.delete(); } catch (Exception ignored) {}
        }
        if (rec.audit != null) {
            try { rec.audit.delete(); } catch (Exception ignored) {}
        }
        return true;
    }

    private StatusProbe readTaskStatus(ScanTask task, String label, List<String> warnings) {
        if (task == null) return new StatusProbe("", false, null);
        try {
            String msg = task.statusMessage();
            return new StatusProbe(msg != null ? msg : "", true, null);
        } catch (UnsupportedOperationException uoe) {
            return new StatusProbe("", false, label + ".statusMessage() not implemented");
        } catch (RuntimeException ex) {
            String detail = label + ".statusMessage() failed: " + ex.getClass().getSimpleName() + ": " + ex.getMessage();
            if (api.logging() != null) api.logging().logToError("[MontoyaBridge] " + detail, ex);
            warnings.add(detail);
            return new StatusProbe("", false, detail);
        }
    }

    private Integer readTaskInt(java.util.function.IntSupplier fn, String label, List<String> warnings) {
        try {
            return fn.getAsInt();
        } catch (UnsupportedOperationException uoe) {
            String detail = label + " not implemented by Montoya";
            warnings.add(detail);
            return null;
        } catch (RuntimeException ex) {
            String detail = label + " failed: " + ex.getClass().getSimpleName() + ": " + ex.getMessage();
            if (api.logging() != null) api.logging().logToError("[MontoyaBridge] " + detail, ex);
            warnings.add(detail);
            return null;
        }
    }

    private static boolean isFinishedMessage(String msg) {
        String lower = msg.toLowerCase(Locale.ROOT);
        return lower.contains("finish") || lower.contains("complet")
            || lower.contains("succeed") || lower.contains("idle");
    }

    private Map<String, Object> buildScanSummary(ScanTaskRecord rec) {
        List<String> warnings = new ArrayList<>();
        SiteMapProgress sm = measureSiteMapProgress(rec);

        Integer nativeCrawlReqs = rec.crawl != null ? readTaskInt(rec.crawl::requestCount, "Crawl.requestCount", warnings) : null;
        Integer nativeAuditReqs = rec.audit != null ? readTaskInt(rec.audit::requestCount, "Audit.requestCount", warnings) : null;
        Integer crawlErrs = rec.crawl != null ? readTaskInt(rec.crawl::errorCount, "Crawl.errorCount", warnings) : null;
        Integer auditErrs = rec.audit != null ? readTaskInt(rec.audit::errorCount, "Audit.errorCount", warnings) : null;

        if (nativeCrawlReqs != null) {
            synchronized (rec) {
                if (nativeCrawlReqs > rec.lastNativeCrawlReqs) {
                    rec.lastNativeCrawlReqs = nativeCrawlReqs;
                    rec.lastProgressAtMs = System.currentTimeMillis();
                }
            }
        }

        TaskIssuesResult issueRes = collectTaskIssues(rec, warnings);
        int issues = issueRes.issues.size();

        String status;
        String statusMsg;
        boolean completionObservable;

        if (rec.stopped) {
            status = "cancelled";
            statusMsg = "cancelled";
            completionObservable = true;
        } else if (rec.audit != null) {
            StatusProbe probe = readTaskStatus(rec.audit, "Audit", warnings);
            if (!probe.implemented) {
                long idleMs = System.currentTimeMillis() - rec.lastProgressAtMs;
                status = idleMs < CRAWL_IDLE_UNKNOWN_MS ? "running" : "unknown";
                statusMsg = "Audit status unavailable (" + (probe.error != null ? probe.error : "unsupported") + ")";
                completionObservable = false;
            } else {
                completionObservable = true;
                if (isFinishedMessage(probe.message)) {
                    status = "succeeded";
                } else {
                    status = "auditing";
                }
                statusMsg = probe.message;
            }
        } else {
            // Crawl-only task: Montoya Crawl.statusMessage() is typically unimplemented
            StatusProbe probe = readTaskStatus(rec.crawl, "Crawl", warnings);
            if (probe.implemented && !probe.message.isEmpty()) {
                completionObservable = true;
                status = isFinishedMessage(probe.message) ? "succeeded" : "running";
                statusMsg = probe.message;
            } else {
                completionObservable = false;
                long idleMs = System.currentTimeMillis() - rec.lastProgressAtMs;
                if (idleMs < CRAWL_IDLE_UNKNOWN_MS) {
                    status = "running";
                    statusMsg = "Crawl running (Montoya Crawl API does not expose completion or reliable request count; new_urls_seen="
                        + sm.deltaUrls.size() + ", sitemap_delta=" + sm.deltaRequests + ")";
                } else {
                    status = "unknown";
                    statusMsg = "Crawl completion unknown (Montoya Crawl API provides no completion signal or reliable request count; new_urls_seen="
                        + sm.deltaUrls.size() + ", sitemap_delta=" + sm.deltaRequests + ")";
                }
            }
        }

        boolean hasNativeReqs = nativeCrawlReqs != null && nativeCrawlReqs > 0;
        // Never alias sitemap_delta into crawl_requests_made: re-crawling mapped URLs sends requests
        // while adding 0 new sitemap entries. Leave crawl_requests_made null when Montoya exposes 0/error.
        Integer crawlRequestsOut = (rec.crawl == null)
            ? Integer.valueOf(0)
            : (hasNativeReqs ? nativeCrawlReqs : null);
        String progressSource = (rec.crawl == null)
            ? "audit"
            : (hasNativeReqs ? "montoya-crawl" : "sitemap-delta");

        Integer combinedErrors = null;
        if (crawlErrs != null || auditErrs != null) {
            combinedErrors = (crawlErrs != null ? crawlErrs : 0) + (auditErrs != null ? auditErrs : 0);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", rec.id);
        out.put("task_id", rec.id);
        out.put("kind", rec.kind);
        out.put("scan_status", status);
        out.put("status", status);
        out.put("status_message", statusMsg);
        out.put("completion_observable", completionObservable);
        out.put("urls", rec.urls);
        out.put("crawl_requests_made", crawlRequestsOut);
        out.put("native_crawl_requests_made", nativeCrawlReqs);
        out.put("new_urls_seen", sm.deltaUrls.size());
        out.put("sitemap_delta", sm.deltaRequests);
        out.put("urls_discovered", sm.deltaUrls.size());
        out.put("target_sitemap_urls", sm.totalUrls.size());
        out.put("progress_source", progressSource);
        out.put("crawl_requests_queued", 0);
        out.put("audit_requests_made", nativeAuditReqs != null ? nativeAuditReqs : 0);
        out.put("error_count", combinedErrors);
        out.put("issue_count", issues);
        out.put("persistent_scope_modified", rec.persistentScopeModified);
        if (issueRes.source != null) {
            out.put("issues_source", issueRes.source);
        }
        out.put("createdAt", rec.createdAt);
        if (!warnings.isEmpty()) {
            out.put("warnings", warnings);
        }
        return out;
    }

    private record TaskIssuesResult(List<Map<String, Object>> issues, String source) {}

    private List<Map<String, Object>> collectSiteMapIssuesForOrigins(Set<String> origins, boolean includeDetails) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (AuditIssue issue : api.siteMap().issues()) {
            boolean matches = matchesTargetOrigin(issue.httpService(), origins);
            if (!matches && issue.baseUrl() != null && !issue.baseUrl().isBlank()) {
                matches = !Collections.disjoint(origins, extractTargetOrigins(List.of(issue.baseUrl())));
            }
            if (matches) {
                out.add(BridgeSupport.serializeIssue(issue, includeDetails));
            }
        }
        return out;
    }

    private TaskIssuesResult collectTaskIssues(ScanTaskRecord rec, List<String> warnings) {
        return collectTaskIssues(rec, warnings, false);
    }

    private TaskIssuesResult collectTaskIssues(ScanTaskRecord rec, List<String> warnings, boolean includeDetails) {
        if (rec.audit == null) {
            return new TaskIssuesResult(Collections.emptyList(), null);
        }
        try {
            List<Map<String, Object>> flat = new ArrayList<>();
            for (AuditIssue issue : rec.audit.issues()) {
                flat.add(BridgeSupport.serializeIssue(issue, includeDetails));
            }
            return new TaskIssuesResult(flat, "montoya-audit");
        } catch (UnsupportedOperationException uoe) {
            warnings.add("Audit.issues() not supported by Montoya; using target-origin siteMap().issues() fallback");
            return new TaskIssuesResult(collectSiteMapIssuesForOrigins(rec.targetOrigins, includeDetails), "sitemap-origin-fallback");
        } catch (RuntimeException ex) {
            String detail = "Audit.issues() failed: " + ex.getClass().getSimpleName() + ": " + ex.getMessage();
            if (api.logging() != null) api.logging().logToError("[MontoyaBridge] " + detail, ex);
            warnings.add(detail);
            return new TaskIssuesResult(collectSiteMapIssuesForOrigins(rec.targetOrigins, includeDetails), "sitemap-origin-fallback");
        }
    }

    private Map<String, Object> buildScanDetail(ScanTaskRecord rec, boolean includeEvents, boolean fullDetail) {
        Map<String, Object> detail = buildScanSummary(rec);
        List<String> detailWarnings = new ArrayList<>();
        TaskIssuesResult issueRes = collectTaskIssues(rec, detailWarnings, fullDetail);
        if (includeEvents) {
            List<Map<String, Object>> events = new ArrayList<>();
            for (Map<String, Object> serialized : issueRes.issues) {
                events.add(Map.of("issue", serialized));
            }
            detail.put("issue_events", events);
        }
        detail.put("issues", issueRes.issues);
        detail.put("issue_count", issueRes.issues.size());
        if (issueRes.source != null) {
            detail.put("issues_source", issueRes.source);
        }
        SiteMapProgress sm = measureSiteMapProgress(rec);
        detail.put("discovered_urls", new ArrayList<>(sm.deltaUrls));
        detail.put("target_urls", new ArrayList<>(sm.totalUrls));
        return detail;
    }

    public Map<String, Object> getScanIssuesPage(String id, int offset, int limit, boolean includeDescriptions) {
        ScanTaskRecord rec = scans.get(id);
        if (rec == null) return null;
        List<String> warnings = new ArrayList<>();
        TaskIssuesResult res = collectTaskIssues(rec, warnings, includeDescriptions);
        int totalAvailable = res.issues.size();
        int from = Math.min(Math.max(0, offset), totalAvailable);
        int to = Math.min(from + Math.max(1, limit), totalAvailable);
        List<Map<String, Object>> page = new ArrayList<>(res.issues.subList(from, to));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", rec.id);
        out.put("task_id", rec.id);
        out.put("total_available", totalAvailable);
        out.put("count", page.size());
        out.put("returned", page.size());
        out.put("offset", offset);
        out.put("limit", limit);
        out.put("truncated", to < totalAvailable);
        if (res.source != null) {
            out.put("issues_source", res.source);
        }
        if (!warnings.isEmpty()) {
            out.put("warnings", warnings);
        }
        out.put("issues", page);
        return out;
    }

    public List<Map<String, Object>> listIssueDefinitions() {
        Map<Integer, Map<String, Object>> byId = new LinkedHashMap<>();
        for (AuditIssue issue : api.siteMap().issues()) {
            AuditIssueDefinition def = issue.definition();
            if (def == null) continue;
            byId.computeIfAbsent(def.typeIndex(), k -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("type_index", def.typeIndex());
                m.put("issue_type_id", def.typeIndex());
                m.put("name", def.name());
                m.put("description", def.background() != null ? def.background() : "");
                m.put("remediation", def.remediation() != null ? def.remediation() : "");
                m.put("typical_severity", def.typicalSeverity() != null ? def.typicalSeverity().name().toLowerCase(Locale.ROOT) : "info");
                return m;
            });
        }
        return new ArrayList<>(byId.values());
    }

    // ── Collaborator OAST ────────────────────────────────────

    private synchronized CollaboratorClient ensureCollaborator(String secretKeyStr) {
        if (secretKeyStr != null && !secretKeyStr.isBlank()) {
            collabClient = api.collaborator().restoreClient(SecretKey.secretKey(secretKeyStr.trim()));
        } else if (collabClient == null) {
            collabClient = api.collaborator().createClient();
        }
        return collabClient;
    }

    public Map<String, Object> collaboratorStatus() {
        CollaboratorClient client = ensureCollaborator(null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("initialized", true);
        out.put("server_address", client.server().address());
        out.put("is_literal_address", client.server().isLiteralAddress());
        out.put("secret_key", client.getSecretKey().toString());
        return out;
    }

    public Map<String, Object> generateCollaboratorPayload(Map<String, Object> body) {
        String customData = null;
        if (body.containsKey("custom_data") && body.get("custom_data") != null) {
            customData = BridgeSupport.optionalString(body.get("custom_data"), "custom_data");
            if (!customData.matches("[A-Za-z0-9]{1,16}")) {
                throw new IllegalArgumentException(
                    "Invalid custom_data: Montoya Collaborator requires strictly 1-16 ASCII alphanumeric characters [A-Za-z0-9]");
            }
        }
        String secret = BridgeSupport.optionalString(body.get("secret_key"), "secret_key");
        CollaboratorClient client = ensureCollaborator(secret);
        CollaboratorPayload payload = customData != null
            ? client.generatePayload(customData)
            : client.generatePayload();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("payload", payload.toString());
        out.put("interaction_id", payload.id().toString());
        out.put("custom_data", payload.customData().orElse(null));
        out.put("server", payload.server().map(CollaboratorServer::address).orElse(client.server().address()));
        out.put("secret_key", client.getSecretKey().toString());
        return out;
    }

    public Map<String, Object> pollCollaboratorInteractions(String filterId, String secretKey) {
        CollaboratorClient client = ensureCollaborator(secretKey);
        List<Interaction> raw = client.getAllInteractions();
        List<Map<String, Object>> parsed = new ArrayList<>();
        for (Interaction ix : raw) {
            String ixId = ix.id().toString();
            if (filterId != null && !filterId.isBlank() && !ixId.equalsIgnoreCase(filterId.trim())) {
                continue;
            }
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("interaction_id", ixId);
            m.put("type", ix.type().name());
            m.put("timestamp", ix.timeStamp() != null ? ix.timeStamp().toString() : null);
            m.put("client_ip", ix.clientIp() != null ? ix.clientIp().getHostAddress() : null);
            m.put("client_port", ix.clientPort());
            m.put("custom_data", ix.customData().orElse(null));

            ix.dnsDetails().ifPresent(dns -> {
                Map<String, Object> d = new LinkedHashMap<>();
                d.put("query_type", dns.queryType().name());
                byte[] qBytes = dns.query().getBytes();
                d.put("query_base64", Base64.getEncoder().encodeToString(qBytes));
                d.put("query_ascii", new String(qBytes, java.nio.charset.StandardCharsets.ISO_8859_1)
                    .replaceAll("[^\\x20-\\x7e]", "."));
                m.put("dns", d);
            });
            ix.httpDetails().ifPresent(http -> {
                Map<String, Object> h = new LinkedHashMap<>();
                h.put("protocol", http.protocol().name());
                HttpRequestResponse rr = http.requestResponse();
                if (rr != null) {
                    if (rr.request() != null) h.put("request", rr.request().toByteArray().toString());
                    if (rr.response() != null) h.put("response", rr.response().toByteArray().toString());
                }
                m.put("http", h);
            });
            ix.smtpDetails().ifPresent(smtp -> {
                Map<String, Object> s = new LinkedHashMap<>();
                s.put("protocol", smtp.protocol().name());
                s.put("conversation", smtp.conversation());
                m.put("smtp", s);
            });
            parsed.add(m);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", parsed.size());
        out.put("server", client.server().address());
        out.put("interactions", parsed);
        return out;
    }
}
