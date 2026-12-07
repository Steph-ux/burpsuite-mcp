/**
 * SCANNER MODULE
 * BurpSuite MCP – wraps BurpSuite Pro REST API scanner endpoints.
 * API base: http://BURP_HOST:BURP_API_PORT  (default 127.0.0.1:1337)
 * Auth header: X-Burp-Api-Token
 */

import { getBurpClient, BurpClient } from "../utils/burp-client.js";
import {
  analyzePassiveExchange,
  getLocalPassiveIssues,
  PASSIVE_ISSUE_DEFINITIONS,
} from "../utils/local-store.js";
import {
  assertNonNegativeInt,
  assertPositiveInt,
  assertValidHttpUrl,
} from "../utils/validation.js";

function communityActiveScannerNotice(toolName: string) {
  return {
    supported: false,
    mode: "community-no-active-scanner",
    tool: toolName,
    message:
      "BurpSuite Active Scanner and its REST API (/v0.1/scan) require BurpSuite Pro. " +
      "When you upgrade to Pro, set BURP_API_KEY in .env to enable native active scanning automatically.",
    community_alternatives: [
      "start_passive_scan (local passive security checks)",
      "get_all_issues / get_issues_for_host (passive findings from MCP traffic)",
      "spider_start_crawl (crawl via Burp Community proxy)",
      "intruder_start_attack (fuzzing via Burp Community proxy)",
      "repeater_send_request (manual request testing via Burp Community proxy)",
    ],
  };
}

function decodeMaybeBase64(input: string): string {
  const trimmed = input.trim();
  if (/^HTTP\/\d\.\d\s+\d{3}/i.test(trimmed)) return input;
  if (/^[A-Za-z0-9+/=]+$/.test(trimmed) && trimmed.length >= 16) {
    try {
      const decoded = Buffer.from(trimmed, "base64").toString("utf8");
      if (/^HTTP\/\d\.\d\s+\d{3}/i.test(decoded) || /<[a-z!]/i.test(decoded)) {
        return decoded;
      }
    } catch {
      /* ignore */
    }
  }
  return input;
}

function parseHttpResponseText(raw: string): {
  statusCode: number;
  headers: Record<string, string>;
  body: string;
} {
  const text = decodeMaybeBase64(raw);
  const sep = text.includes("\r\n\r\n") ? "\r\n\r\n" : "\n\n";
  const lineSep = text.includes("\r\n") ? "\r\n" : "\n";
  const idx = text.indexOf(sep);
  const head = idx >= 0 ? text.slice(0, idx) : text;
  const body = idx >= 0 ? text.slice(idx + sep.length) : "";
  const lines = head.split(lineSep);
  const statusMatch = (lines[0] ?? "").match(/HTTP\/\d\.\d\s+(\d{3})/i);
  const statusCode = statusMatch ? Number(statusMatch[1]) : 200;
  const headers: Record<string, string> = {};
  for (const line of lines.slice(1)) {
    const c = line.indexOf(":");
    if (c > 0) {
      headers[line.slice(0, c).trim().toLowerCase()] = line.slice(c + 1).trim();
    }
  }
  return { statusCode, headers, body };
}

export async function analyzeCommunityLiveSitemap(
  burpClient: BurpClient,
  host?: string
): Promise<{ mode: string; count: number; issues: ReturnType<typeof getLocalPassiveIssues> }> {
  try {
    const query = host ? `?host=${encodeURIComponent(host)}` : "";
    const sitemapRes = await burpClient.get<Array<Record<string, unknown>>>(
      `/v0.1/target/sitemap${query}`
    );
    if (Array.isArray(sitemapRes)) {
      for (const node of sitemapRes) {
        const req = (node.request as Record<string, unknown>) ?? {};
        const res = (node.response as Record<string, unknown>) ?? {};
        const url =
          (req.url as string) ||
          `${(node.protocol as string) ?? "http"}://${(node.host as string) ?? ""}${(node.path as string) ?? "/"}`;
        if (!url || !node.host) continue;
        const headers = (res.headers as Record<string, string>) ?? {};
        const body = (res.body as string) ?? "";
        if (Object.keys(headers).length > 0 || body.length > 0) {
          analyzePassiveExchange({
            url,
            statusCode: (res.statusCode as number) ?? (node.responseCode as number),
            responseHeaders: headers,
            responseBody: body,
          });
        }
      }
      const issues = getLocalPassiveIssues(host);
      return { mode: "community-bridge-passive", count: issues.length, issues };
    }
  } catch {
    /* ignore if sitemap not reachable; return local passive issues below */
  }
  const issues = getLocalPassiveIssues(host);
  return { mode: "community-local-passive", count: issues.length, issues };
}

// ─── Types ───────────────────────────────────────────────────────────────────

export interface ScanIssue {
  name: string;
  severity: "high" | "medium" | "low" | "info" | string;
  confidence: "certain" | "firm" | "tentative" | string;
  host: string;
  path: string;
  description: string;
  remediation: string;
  issue_type?: number;
  serial_number?: string;
}

export interface ScanTask {
  task_id: string;
  status: string;
  scan_status?: string;
  urls?: string[];
  created_at?: string;
}

export interface McpTool {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  handler: (args: Record<string, unknown>, burpClient: BurpClient) => Promise<unknown>;
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/**
 * Normalise an issue object from the Burp API into our ScanIssue shape.
 * Burp returns snake_case; we keep it consistent and fill missing fields.
 */
function normaliseIssue(raw: Record<string, unknown>): ScanIssue {
  return {
    name: (raw.name ?? raw.issue_type_id ?? "Unknown") as string,
    severity: (raw.severity ?? "info") as string,
    confidence: (raw.confidence ?? "tentative") as string,
    host: (raw.origin ?? raw.host ?? "") as string,
    path: (raw.path ?? "/") as string,
    description: (raw.description ?? raw.detail ?? "") as string,
    remediation: (raw.remediation ?? raw.recommendation ?? "") as string,
    issue_type: raw.type_index as number | undefined,
    serial_number: (raw.serial_number ?? raw.id) as string | undefined,
  };
}

export async function fetchIssueDefinitionsMap(
  burpClient: BurpClient
): Promise<{ raw: unknown; definitions: Record<number, Record<string, unknown>> }> {
  let raw: unknown = [];
  for (const endpoint of ["/v0.1/issue-definitions", "/v0.1/knowledge_base/issue_definitions"]) {
    try {
      raw = await burpClient.get(endpoint);
      break;
    } catch (err) {
      if (BurpClient.isConnectionError(err) || BurpClient.isCommunityBridgeUnsupported(err)) {
        throw err;
      }
      if (err instanceof Error && /^BurpClient \[404\]/.test(err.message)) {
        continue;
      }
      throw err;
    }
  }

  const definitions: Record<number, Record<string, unknown>> = {};
  const rawDefs = Array.isArray(raw)
    ? raw
    : ((raw as Record<string, unknown>)?.issue_definitions ?? []);
  for (const def of rawDefs as Record<string, unknown>[]) {
    const idx = def.type_index ?? def.issue_type_id;
    if (idx !== undefined) {
      definitions[idx as number] = def;
    }
  }
  return { raw, definitions };
}

export async function fetchBridgeScannerIssues(
  burpClient: BurpClient,
  host?: string
): Promise<ScanIssue[]> {
  const flat = await burpClient
    .get<{ issues?: Record<string, unknown>[] }>("/v0.1/scanner/issues", {
      params: host ? { host } : undefined,
    })
    .catch(() => null);
  return (flat?.issues ?? []).map(normaliseIssue);
}

// ─── Tool definitions ─────────────────────────────────────────────────────────

const VALID_SCAN_MODES = ["crawl_and_audit", "active_audit", "passive_audit", "crawl"] as const;

interface CapturedRequestInput {
  url?: string;
  request: string;
  response?: string;
}

function validateStringArray(val: unknown, fieldName: string): string[] {
  if (!Array.isArray(val)) {
    throw new Error(`Invalid ${fieldName}: expected an array of strings.`);
  }
  return val.map((item, idx) => {
    if (typeof item !== "string" || !item.trim()) {
      throw new Error(`Invalid ${fieldName}[${idx}]: must be a non-empty string.`);
    }
    return item.trim();
  });
}

function validateCapturedRequests(val: unknown): Array<{ url?: string; request: string; response?: string }> {
  if (!Array.isArray(val)) {
    throw new Error("Invalid captured_requests: expected an array of request/response objects.");
  }
  return val.map((item, idx) => {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new Error(`Invalid captured_requests[${idx}]: expected an object.`);
    }
    const obj = item as CapturedRequestInput;
    if (typeof obj.request !== "string" || !obj.request.trim()) {
      throw new Error(`Invalid captured_requests[${idx}].request: must be a non-empty HTTP request string.`);
    }
    if (obj.response !== undefined && typeof obj.response !== "string") {
      throw new Error(`Invalid captured_requests[${idx}].response: expected a string.`);
    }
    const validUrl = obj.url !== undefined ? assertValidHttpUrl(obj.url, `captured_requests[${idx}].url`) : undefined;
    return {
      ...(validUrl ? { url: validUrl } : {}),
      request: obj.request,
      ...(obj.response !== undefined ? { response: obj.response } : {}),
    };
  });
}

const startScan: McpTool = {
  name: "start_scan",
  description:
    "Launch an active, crawl_and_audit, crawl, or passive_audit scan using BurpSuite Pro. " +
    "Provide non-empty 'urls' and/or 'captured_requests'. Returns the task_id used to monitor or stop the scan.",
  inputSchema: {
    type: "object",
    properties: {
      urls: {
        type: "array",
        items: { type: "string" },
        description: "List of seed URLs to scan (optional if captured_requests is provided).",
      },
      captured_requests: {
        type: "array",
        items: {
          type: "object",
          properties: {
            url: { type: "string", description: "Target URL associated with the request." },
            request: { type: "string", description: "Raw HTTP request (plain text or base64)." },
            response: { type: "string", description: "Optional raw HTTP response (plain text or base64)." },
          },
          required: ["request"],
        },
        description: "Optional pre-captured request/response pairs for passive_audit / targeted scanning.",
      },
      scan_configurations: {
        type: "array",
        items: {
          type: "object",
          properties: {
            name: { type: "string", description: "Name of a saved scan configuration in Burp." },
          },
          required: ["name"],
        },
        description: "Named scan configurations to apply (optional).",
      },
      scan_mode: {
        type: "string",
        enum: ["crawl_and_audit", "active_audit", "passive_audit", "crawl"],
        description: "Scan mode for the Pro Montoya bridge (default: crawl_and_audit).",
      },
      scope_included: {
        type: "array",
        items: { type: "string" },
        description: "URL prefixes or regexes included for this scan task.",
      },
      scope_excluded: {
        type: "array",
        items: { type: "string" },
        description: "URL prefixes excluded for this scan task.",
      },
      apply_scope: {
        type: "boolean",
        default: false,
        description:
          "If true, also add scope_included / scope_excluded rules to Burp's persistent project target scope (default: false; keeps persistent Burp scope untouched).",
      },
    },
    required: [],
  },
  async handler(args, burpClient) {
    const urls =
      args.urls !== undefined
        ? (Array.isArray(args.urls)
            ? args.urls.map((u, i) => assertValidHttpUrl(u, `urls[${i}]`))
            : (() => {
                throw new Error("Invalid urls: expected an array of http:// or https:// URLs.");
              })())
        : [];
    const capturedRequests =
      args.captured_requests !== undefined ? validateCapturedRequests(args.captured_requests) : [];

    if (urls.length === 0 && capturedRequests.length === 0) {
      throw new Error(
        "Invalid start_scan arguments: provide at least one non-empty 'urls' or 'captured_requests' entry."
      );
    }

    let scan_configurations: Array<{ name: string }> = [];
    if (args.scan_configurations !== undefined) {
      if (!Array.isArray(args.scan_configurations)) {
        throw new Error("Invalid scan_configurations: expected an array.");
      }
      scan_configurations = args.scan_configurations.map((cfg, i) => {
        if (!cfg || typeof cfg !== "object" || typeof (cfg as { name?: unknown }).name !== "string" || !(cfg as { name: string }).name.trim()) {
          throw new Error(`Invalid scan_configurations[${i}]: requires non-empty string 'name'.`);
        }
        return { name: (cfg as { name: string }).name.trim() };
      });
    }

    const scan_mode = args.scan_mode as string | undefined;
    if (
      scan_mode !== undefined &&
      !VALID_SCAN_MODES.includes(scan_mode as (typeof VALID_SCAN_MODES)[number])
    ) {
      throw new Error(
        `Invalid scan_mode ("${String(scan_mode)}"): expected one of ${VALID_SCAN_MODES.join(", ")}.`
      );
    }

    if (args.apply_scope !== undefined && typeof args.apply_scope !== "boolean") {
      throw new Error(`Invalid apply_scope (${String(args.apply_scope)}): must be a boolean.`);
    }
    const applyScope = args.apply_scope === true;

    const scope_included =
      args.scope_included !== undefined
        ? validateStringArray(args.scope_included, "scope_included")
        : urls;
    const scope_excluded =
      args.scope_excluded !== undefined
        ? validateStringArray(args.scope_excluded, "scope_excluded")
        : [];

    const payload: Record<string, unknown> = {
      apply_scope: applyScope,
      ...(urls.length > 0 ? { urls } : {}),
      ...(capturedRequests.length > 0 ? { captured_requests: capturedRequests } : {}),
      ...(scope_included.length > 0 || scope_excluded.length > 0
        ? {
            scope: {
              include: scope_included.map((p) => ({ rule: p })),
              exclude: scope_excluded.map((p) => ({ rule: p })),
            },
          }
        : {}),
    };

    if (scan_configurations.length > 0) {
      payload.scan_configurations = scan_configurations;
    }
    if (scan_mode) {
      payload.scan_mode = scan_mode;
    }

    return burpClient.withRestFallback(
      async () => {
        const response = await burpClient.postRaw("/v0.1/scan", payload);
        // Burp returns 201 with a Location header; task_id is in the Location path.
        const location: string = (response.headers?.location as string) ?? "";
        const task_id = location.split("/").pop() ?? (response.data as Record<string, unknown>)?.task_id ?? "";

        return {
          mode: "burp-rest-api",
          task_id,
          message: `Scan started. Monitor with get_scan_status task_id="${task_id}".`,
          raw: response.data,
        };
      },
      () => communityActiveScannerNotice("start_scan")
    );
  },
};

// ─────────────────────────────────────────────────────────────────────────────

const getScanStatus: McpTool = {
  name: "get_scan_status",
  description:
    "Get the current status and compact progress of a BurpSuite scan by its task_id. " +
    "Full vulnerability details/remediation are fetched via paginated `get_scan_issues`. " +
    "For Montoya tasks: progress_source='audit' has crawl_requests_made:0; progress_source='sitemap-delta' has crawl_requests_made:null (track new_urls_seen/sitemap_delta).",
  inputSchema: {
    type: "object",
    properties: {
      task_id: {
        type: "string",
        description: "The scan task ID returned by start_scan.",
      },
    },
    required: ["task_id"],
  },
  async handler(args, burpClient) {
    const { task_id } = args as { task_id: string };
    return burpClient.withRestFallback(
      () => burpClient.get(`/v0.1/scan/${encodeURIComponent(task_id)}`),
      () => communityActiveScannerNotice("get_scan_status")
    );
  },
};

// ─────────────────────────────────────────────────────────────────────────────

const getScanIssues: McpTool = {
  name: "get_scan_issues",
  description:
    "Retrieve paginated vulnerability issues found by a specific scan (`limit`, `offset`, optional `include_descriptions`). " +
    "Falls back to target-origin siteMap().issues() in Montoya Bridge mode when Audit.issues() is unsupported, surfacing warnings when applicable.",
  inputSchema: {
    type: "object",
    properties: {
      task_id: {
        type: "string",
        description: "The scan task ID returned by start_scan.",
      },
      limit: {
        type: "number",
        default: 50,
        description: "Maximum number of issues to return per page (default: 50).",
      },
      offset: {
        type: "number",
        default: 0,
        description: "Zero-based pagination offset into task issues (default: 0).",
      },
      include_descriptions: {
        type: "boolean",
        default: true,
        description: "Include issue detail/description/remediation text (default: true). Set false for compact listing.",
      },
    },
    required: ["task_id"],
  },
  async handler(args, burpClient) {
    const { task_id } = args as { task_id: string };
    const limit = assertPositiveInt(args.limit, "limit", 50);
    const offset = assertNonNegativeInt(args.offset, "offset", 0);
    if (args.include_descriptions !== undefined && typeof args.include_descriptions !== "boolean") {
      throw new Error(`Invalid include_descriptions (${String(args.include_descriptions)}): must be a boolean.`);
    }
    const includeDescriptions = args.include_descriptions !== false;

    return burpClient.withRestFallback(
      async () => {
        let response: Record<string, unknown>;
        let serverPaged = false;
        try {
          response = await burpClient.get<Record<string, unknown>>(
            `/v0.1/scan/${encodeURIComponent(task_id)}/issues`,
            {
              params: {
                limit,
                offset,
                include_descriptions: includeDescriptions,
              },
            }
          );
          serverPaged = true;
        } catch (err) {
          if (BurpClient.isConnectionError(err) || BurpClient.isCommunityBridgeUnsupported(err)) {
            throw err;
          }
          if (!(err instanceof Error && /^BurpClient \[404\]/.test(err.message))) {
            throw err;
          }
          response = await burpClient.get<Record<string, unknown>>(
            `/v0.1/scan/${encodeURIComponent(task_id)}?full=1`
          );
        }

        const rawIssues: Record<string, unknown>[] = Array.isArray(response?.issues)
          ? (response.issues as Record<string, unknown>[])
          : Array.isArray(response?.issue_events)
          ? (response.issue_events as Record<string, unknown>[]).map(
              (evt: Record<string, unknown>) =>
                (evt.issue as Record<string, unknown>) ?? evt,
            )
          : [];

        const normalizedAll: ScanIssue[] = rawIssues.map((raw) => {
          const item = normaliseIssue(raw);
          if (!includeDescriptions) {
            return { ...item, description: "", remediation: "" };
          }
          return item;
        });

        const paged = serverPaged
          ? normalizedAll
          : normalizedAll.slice(offset, offset + limit);
        const totalAvailable =
          serverPaged && typeof response?.total_available === "number"
            ? (response.total_available as number)
            : normalizedAll.length;
        const truncated =
          serverPaged && typeof response?.truncated === "boolean"
            ? (response.truncated as boolean)
            : offset + paged.length < totalAvailable;

        return {
          mode: "burp-rest-api",
          task_id,
          total_available: totalAvailable,
          count: paged.length,
          returned: paged.length,
          offset,
          limit,
          truncated,
          issues: paged,
          ...(typeof response?.issues_source === "string"
            ? { issues_source: response.issues_source }
            : {}),
          ...(Array.isArray(response?.warnings) && response.warnings.length > 0
            ? { warnings: response.warnings }
            : {}),
        };
      },
      () => {
        const all = getLocalPassiveIssues();
        const paged = all.slice(offset, offset + limit);
        return {
          ...communityActiveScannerNotice("get_scan_issues"),
          total_available: all.length,
          count: paged.length,
          returned: paged.length,
          offset,
          limit,
          truncated: offset + paged.length < all.length,
          passive_issues: paged,
        };
      }
    );
  },
};

// ─────────────────────────────────────────────────────────────────────────────

const stopScan: McpTool = {
  name: "stop_scan",
  description: "Abort (cancel) a running BurpSuite scan by its task_id.",
  inputSchema: {
    type: "object",
    properties: {
      task_id: {
        type: "string",
        description: "The scan task ID to stop.",
      },
    },
    required: ["task_id"],
  },
  async handler(args, burpClient) {
    const { task_id } = args as { task_id: string };
    return burpClient.withRestFallback(
      async () => {
        await burpClient.delete(`/v0.1/scan/${task_id}`);
        return { task_id, message: `Scan ${task_id} has been stopped.` };
      },
      () => communityActiveScannerNotice("stop_scan")
    );
  },
};

// ─────────────────────────────────────────────────────────────────────────────

const listScans: McpTool = {
  name: "list_scans",
  description:
    "List all active and completed scans managed by BurpSuite Pro ({mode, count, items}). " +
    "Note: crawl_requests_made is 0 for audit-only tasks (progress_source='audit') and null for sitemap-delta crawls when Montoya Crawl.requestCount() is 0.",
  inputSchema: {
    type: "object",
    properties: {},
  },
  async handler(_args, burpClient) {
    return burpClient.withRestFallback(
      async () => {
        const raw = await burpClient.get<unknown>("/v0.1/scan");
        const items = Array.isArray(raw)
          ? raw
          : ((raw as Record<string, unknown>)?.items as unknown[]) ?? [];
        return { mode: "burp-rest-api", count: items.length, items };
      },
      () => ({
        mode: "community-no-active-scanner",
        count: 0,
        scans: [],
        items: [],
        message: "No active scans (BurpSuite Pro REST API not reachable).",
      })
    );
  },
};

// ─────────────────────────────────────────────────────────────────────────────

const startPassiveScan: McpTool = {
  name: "start_passive_scan",
  description:
    "Submit a captured HTTP request/response pair for passive scanning. " +
    "Burp will analyse it without sending any additional traffic.",
  inputSchema: {
    type: "object",
    properties: {
      url: {
        type: "string",
        description: "The URL that the request was sent to.",
      },
      request: {
        type: "string",
        description: "Raw HTTP request (base64-encoded or plain text).",
      },
      response: {
        type: "string",
        description: "Raw HTTP response (base64-encoded or plain text).",
      },
    },
    required: ["url", "request", "response"],
  },
  async handler(args, burpClient) {
    const validUrl = assertValidHttpUrl(args.url, "url");
    if (typeof args.request !== "string" || !args.request.trim()) {
      throw new Error("Invalid request: must be a non-empty HTTP request string.");
    }
    if (typeof args.response !== "string" || !args.response.trim()) {
      throw new Error("Invalid response: must be a non-empty HTTP response string.");
    }
    const request = args.request;
    const response = args.response;

    const payload = {
      urls: [validUrl],
      scan_mode: "passive_audit",
      apply_scope: false,
      scan_configurations: [{ name: "Crawl limit - 10 requests" }],
      scope: { include: [{ rule: validUrl }], exclude: [] },
      captured_requests: [
        {
          request: Buffer.from(request).toString("base64"),
          response: Buffer.from(response).toString("base64"),
          url: validUrl,
        },
      ],
    };

    return burpClient.withRestFallback(
      async () => {
        const res = await burpClient.postRaw<Record<string, unknown>>("/v0.1/scan", payload);
        const location: string = (res.headers?.location as string) ?? "";
        const task_id = location.split("/").pop() ?? (res.data as Record<string, unknown>)?.task_id ?? "";
        return { mode: "burp-rest-api", task_id, message: "Passive scan started.", url: validUrl };
      },
      () => {
        const parsed = parseHttpResponseText(response);
        const issues = analyzePassiveExchange({
          url: validUrl,
          statusCode: parsed.statusCode,
          responseHeaders: parsed.headers,
          responseBody: parsed.body,
        });
        return {
          mode: "community-local-passive",
          url: validUrl,
          issues_found: issues.length,
          issues,
        };
      }
    );
  },
};

// ─────────────────────────────────────────────────────────────────────────────

const getAllIssues: McpTool = {
  name: "get_all_issues",
  description:
    "Retrieve all vulnerability issues site-wide by cross-referencing issue definitions " +
    "with the target sitemap. Returns a combined list with full issue detail.",
  inputSchema: {
    type: "object",
    properties: {},
  },
  async handler(_args, burpClient) {
    return burpClient.withRestFallback(
      async () => {
        const [{ definitions }, sitemapRes] = await Promise.all([
          fetchIssueDefinitionsMap(burpClient),
          burpClient.get("/v0.1/target/sitemap"),
        ]);

        // Collect all issues from sitemap nodes
        const allIssues: ScanIssue[] = [];
        const sitemap: Record<string, unknown>[] = Array.isArray(sitemapRes)
          ? (sitemapRes as Record<string, unknown>[])
          : (((sitemapRes as Record<string, unknown>)?.sitemap as Record<string, unknown>[]) ?? []);

        for (const node of sitemap) {
          const nodeIssues: Record<string, unknown>[] = Array.isArray(node.issues)
            ? (node.issues as Record<string, unknown>[])
            : [];
          for (const issue of nodeIssues) {
            const typeIdx = issue.type_index as number | undefined;
            const def = typeIdx !== undefined ? definitions[typeIdx] : undefined;
            allIssues.push(
              normaliseIssue({
                ...issue,
                description: (issue.description ?? def?.description ?? "") as string,
                remediation: (issue.remediation ?? def?.remediation ?? "") as string,
                name: (issue.name ?? def?.name ?? "Unknown") as string,
              })
            );
          }
        }

        // Also include bridge-wide Pro issues if sitemap nodes omitted any
        if (allIssues.length === 0) {
          allIssues.push(...(await fetchBridgeScannerIssues(burpClient)));
        }

        return { mode: "burp-rest-api", count: allIssues.length, issues: allIssues };
      },
      () => analyzeCommunityLiveSitemap(burpClient)
    );
  },
};

// ─────────────────────────────────────────────────────────────────────────────

const getIssueDefinitions: McpTool = {
  name: "get_issue_definitions",
  description:
    "Retrieve the list of vulnerability type definitions known to BurpSuite ({mode, count, items}), " +
    "including their names, descriptions, typical severities and remediation guidance.",
  inputSchema: {
    type: "object",
    properties: {},
  },
  async handler(_args, burpClient) {
    return burpClient.withRestFallback(
      async () => {
        const raw = (await fetchIssueDefinitionsMap(burpClient)).raw;
        const items = Array.isArray(raw)
          ? raw
          : ((raw as Record<string, unknown>)?.issue_definitions as unknown[]) ??
            ((raw as Record<string, unknown>)?.items as unknown[]) ??
            [];
        return { mode: "burp-rest-api", count: items.length, items };
      },
      () => ({
        mode: "community-local-passive",
        count: PASSIVE_ISSUE_DEFINITIONS.length,
        issue_definitions: PASSIVE_ISSUE_DEFINITIONS,
        items: PASSIVE_ISSUE_DEFINITIONS,
      })
    );
  },
};

// ─────────────────────────────────────────────────────────────────────────────

const getIssuesForHost: McpTool = {
  name: "get_issues_for_host",
  description:
    "Retrieve all vulnerability issues found for a specific host (origin). " +
    "Searches the sitemap and returns matching issues with full detail.",
  inputSchema: {
    type: "object",
    properties: {
      host: {
        type: "string",
        description:
          "The host to filter by, e.g. 'https://example.com' or 'example.com'. " +
          "Matching is performed on the origin/host field of sitemap nodes.",
      },
    },
    required: ["host"],
  },
  async handler(args, burpClient) {
    const { host } = args as { host: string };

    return burpClient.withRestFallback(
      async () => {
        const [sitemapRes, { definitions }] = await Promise.all([
          burpClient.get("/v0.1/target/sitemap", { params: { base_url: host } }),
          fetchIssueDefinitionsMap(burpClient),
        ]);

        // Collect issues for the given host
        const sitemap: Record<string, unknown>[] = Array.isArray(sitemapRes)
          ? (sitemapRes as Record<string, unknown>[])
          : (((sitemapRes as Record<string,unknown>)?.sitemap as Record<string,unknown>[]) ?? []);

        const normalise = (h: string) => h.replace(/\/$/, "").toLowerCase();
        const targetHost = normalise(host);

        const issues: ScanIssue[] = [];
        for (const node of sitemap) {
          const nodeHost = normalise(
            (node.origin ?? node.host ?? node.url ?? "") as string,
          );
          if (!nodeHost.includes(targetHost) && !targetHost.includes(nodeHost)) continue;

          const nodeIssues: Record<string, unknown>[] = Array.isArray(node.issues)
            ? (node.issues as Record<string, unknown>[])
            : [];
          for (const issue of nodeIssues) {
            const typeIdx = issue.type_index as number | undefined;
            const def = typeIdx !== undefined ? definitions[typeIdx] : undefined;
            issues.push(
              normaliseIssue({
                ...issue,
                host: nodeHost,
                description: (issue.description ?? def?.description ?? "") as string,
                remediation: (issue.remediation ?? def?.remediation ?? "") as string,
                name: (issue.name ?? def?.name ?? "Unknown") as string,
              }),
            );
          }
        }

        if (issues.length === 0) {
          issues.push(...(await fetchBridgeScannerIssues(burpClient, host)));
        }

        return { mode: "burp-rest-api", host, count: issues.length, issues };
      },
      () => analyzeCommunityLiveSitemap(burpClient, host)
    );
  },
};

// ─── Export ───────────────────────────────────────────────────────────────────

export const SCANNER_TOOLS: McpTool[] = [
  startScan,
  getScanStatus,
  getScanIssues,
  stopScan,
  listScans,
  startPassiveScan,
  getAllIssues,
  getIssueDefinitions,
  getIssuesForHost,
];

export default SCANNER_TOOLS;
