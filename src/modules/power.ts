// ============================================================
// BurpSuite MCP – Montoya 2026.7 Power Features Module
// Exposes:
//  - Native HTTP/1.1 & HTTP/2 send (with Burp sessions/macros)
//  - Native RequestExecutionEngine batch / race-condition burst
//  - Cookie Jar inspection & mutation
//  - SiteMap request/issue injection & Proxy annotations
//  - Active extension WebSockets (connect/send/receive/list/close)
//  - Native Burp Pro HTML/XML report export, User Options & shutdown
// ============================================================

import { BurpClient } from "../utils/burp-client.js";
import {
  assertNonNegativeInt,
  assertPositiveInt,
} from "../utils/validation.js";

interface McpTool {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  handler: (args: Record<string, unknown>, burpClient: BurpClient) => Promise<unknown>;
}

function montoyaRequiredNotice(toolName: string, detail: string) {
  return {
    supported: false,
    mode: "montoya-bridge-required",
    tool: toolName,
    message:
      `${toolName} requires the Montoya Full Pro Bridge JAR (burp-extension/burpsuite-mcp-bridge.jar) listening on :1337 (${detail}).`,
  };
}

async function withMontoya<T>(
  burpClient: BurpClient,
  toolName: string,
  detail: string,
  fn: () => Promise<T>
): Promise<T | ReturnType<typeof montoyaRequiredNotice>> {
  return burpClient.withRestFallback(
    async () => {
      try {
        return await fn();
      } catch (err) {
        if (err instanceof Error && /^BurpClient \[(404|501)\]/.test(err.message)) {
          return {
            ...montoyaRequiredNotice(toolName, detail),
            bridge_response: err.message,
          };
        }
        throw err;
      }
    },
    () => montoyaRequiredNotice(toolName, detail)
  );
}

// ── Block 1: Native Montoya HTTP & RequestExecutionEngine ──────────────────

const httpSendNative: McpTool = {
  name: "http_send_native",
  description:
    "Send a single HTTP request using Burp's native Montoya HTTP stack (supports HTTP/1.1, HTTP/2, HTTP_2_IGNORE_ALPN, SNI, connection reuse, Burp Session Handling Rules, and Macros).",
  inputSchema: {
    type: "object",
    properties: {
      url: { type: "string", description: "Target URL (optional if host/port/protocol provided)." },
      host: { type: "string", description: "Target hostname or IP." },
      port: { type: "number", description: "Target port." },
      protocol: { type: "string", enum: ["http", "https"], description: "Protocol (default https)." },
      use_https: { type: "boolean", description: "Explicit TLS toggle." },
      method: { type: "string", description: "HTTP method when not using raw request (default GET)." },
      path: { type: "string", description: "Request path + query." },
      headers: { type: "object", additionalProperties: { type: "string" }, description: "HTTP headers." },
      body: { type: "string", description: "Request body." },
      raw: { type: "string", description: "Full raw HTTP request text." },
      http_mode: {
        type: "string",
        enum: ["AUTO", "HTTP_1", "HTTP_2", "HTTP_2_IGNORE_ALPN"],
        description: "HTTP protocol mode (default AUTO).",
      },
      redirection_mode: {
        type: "string",
        enum: ["NEVER", "SAME_HOST", "IN_SCOPE", "ALWAYS"],
        description: "Redirection handling (default NEVER).",
      },
      connection_id: { type: "string", description: "Optional persistent connection identifier." },
      sni: { type: "string", description: "Optional TLS Server Name Indicator override." },
      verify_tls: { type: "boolean", description: "Enable upstream TLS certificate verification." },
      response_timeout_ms: { type: "number", description: "Optional response timeout in milliseconds." },
      max_body: { type: "number", description: "Max response/request body chars returned (default 100000)." },
    },
    required: [],
  },
  async handler(args, burpClient) {
    return withMontoya(
      burpClient,
      "http_send_native",
      "uses POST /v0.1/http/send",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.post<Record<string, unknown>>("/v0.1/http/send", args)),
      })
    );
  },
};

const httpEngineBatch: McpTool = {
  name: "http_engine_batch",
  description:
    "Execute a high-concurrency batch or race-condition burst of HTTP requests through Burp's native Montoya RequestExecutionEngine (up to 500 requests, configurable concurrency/throttle/retries).",
  inputSchema: {
    type: "object",
    properties: {
      name: { type: "string", description: "Optional engine execution label." },
      requests: {
        type: "array",
        items: { type: "object", additionalProperties: true },
        description: "Array of request objects ({ label?, url?/host/port/protocol, method?, path?, headers?, body?, raw? }).",
      },
      concurrent_limit: { type: "number", description: "Max concurrent requests (1..100)." },
      throttle_ms: { type: "number", description: "Optional inter-request throttle in ms." },
      max_retries: { type: "number", description: "Optional max retries on failure (0..5)." },
      timeout_ms: { type: "number", description: "Total execution timeout in ms (default 60000)." },
      include_body: { type: "boolean", description: "Include response bodies in results (default true)." },
      max_body: { type: "number", description: "Max body chars per response (default 16384)." },
    },
    required: ["requests"],
  },
  async handler(args, burpClient) {
    if (!Array.isArray(args.requests) || args.requests.length === 0) {
      throw new Error("Invalid requests: provide a non-empty array of request specifications.");
    }
    return withMontoya(
      burpClient,
      "http_engine_batch",
      "uses POST /v0.1/http/engine/send",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.post<Record<string, unknown>>("/v0.1/http/engine/send", args)),
      })
    );
  },
};

// ── Block 2: Cookie Jar, SiteMap Injection & Proxy Annotations ─────────────

const cookiesList: McpTool = {
  name: "cookies_list",
  description: "List cookies currently stored in Burp Suite's native Cookie Jar (optionally filtered by domain substring).",
  inputSchema: {
    type: "object",
    properties: {
      domain: { type: "string", description: "Optional domain substring filter." },
    },
    required: [],
  },
  async handler(args, burpClient) {
    return withMontoya(
      burpClient,
      "cookies_list",
      "uses GET /v0.1/http/cookies",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.get<Record<string, unknown>>("/v0.1/http/cookies", {
          params: args.domain ? { domain: String(args.domain) } : undefined,
        })),
      })
    );
  },
};

const cookiesSet: McpTool = {
  name: "cookies_set",
  description: "Add or update a cookie directly inside Burp Suite's native Cookie Jar.",
  inputSchema: {
    type: "object",
    properties: {
      name: { type: "string", description: "Cookie name." },
      value: { type: "string", description: "Cookie value." },
      domain: { type: "string", description: "Cookie domain (e.g. example.com)." },
      path: { type: "string", description: "Cookie path (default '/')." },
      expiration: { type: "string", description: "Optional ISO-8601 zoned expiration timestamp." },
    },
    required: ["name", "value", "domain"],
  },
  async handler(args, burpClient) {
    return withMontoya(
      burpClient,
      "cookies_set",
      "uses POST /v0.1/http/cookies",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.post<Record<string, unknown>>("/v0.1/http/cookies", args)),
      })
    );
  },
};

const sitemapAddItem: McpTool = {
  name: "sitemap_add_item",
  description: "Inject a request/response item (with optional notes and highlight color) directly into Burp's live Target SiteMap.",
  inputSchema: {
    type: "object",
    properties: {
      url: { type: "string", description: "Target URL." },
      host: { type: "string", description: "Target hostname." },
      port: { type: "number", description: "Target port." },
      protocol: { type: "string", enum: ["http", "https"], description: "Protocol." },
      method: { type: "string", description: "HTTP method." },
      path: { type: "string", description: "Request path." },
      headers: { type: "object", additionalProperties: { type: "string" } },
      body: { type: "string" },
      raw: { type: "string", description: "Raw HTTP request." },
      raw_response: { type: "string", description: "Optional raw HTTP response." },
      notes: { type: "string", description: "Optional annotation notes." },
      highlight: {
        type: "string",
        enum: ["NONE", "RED", "ORANGE", "YELLOW", "GREEN", "CYAN", "BLUE", "PINK", "MAGENTA", "GRAY"],
      },
    },
    required: [],
  },
  async handler(args, burpClient) {
    return withMontoya(
      burpClient,
      "sitemap_add_item",
      "uses POST /v0.1/target/sitemap",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.post<Record<string, unknown>>("/v0.1/target/sitemap", args)),
      })
    );
  },
};

const scannerAddIssue: McpTool = {
  name: "scanner_add_issue",
  description: "Add a custom AuditIssue directly into Burp Pro's live SiteMap / Issues dashboard (with optional request/response evidence).",
  inputSchema: {
    type: "object",
    properties: {
      name: { type: "string", description: "Issue title." },
      base_url: { type: "string", description: "Affected URL (e.g. https://target/api/users)." },
      severity: { type: "string", enum: ["HIGH", "MEDIUM", "LOW", "INFORMATION", "FALSE_POSITIVE"] },
      confidence: { type: "string", enum: ["CERTAIN", "FIRM", "TENTATIVE"] },
      detail: { type: "string", description: "Technical issue detail." },
      remediation: { type: "string", description: "Remediation guidance." },
      background: { type: "string", description: "Optional issue background." },
      remediation_background: { type: "string", description: "Optional remediation background." },
      raw_request: { type: "string", description: "Optional raw HTTP request evidence." },
      raw_response: { type: "string", description: "Optional raw HTTP response evidence." },
    },
    required: ["name", "base_url"],
  },
  async handler(args, burpClient) {
    return withMontoya(
      burpClient,
      "scanner_add_issue",
      "uses POST /v0.1/scanner/issues",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.post<Record<string, unknown>>("/v0.1/scanner/issues", args)),
      })
    );
  },
};

const proxyAnnotateItem: McpTool = {
  name: "proxy_annotate_item",
  description: "Set notes/comment and/or highlight color on an existing Burp Proxy HTTP history item by numeric ID.",
  inputSchema: {
    type: "object",
    properties: {
      id: { type: "number", description: "Proxy history item numeric ID (>= 1)." },
      notes: { type: "string", description: "Comment / note text to attach." },
      highlight: {
        type: "string",
        enum: ["NONE", "RED", "ORANGE", "YELLOW", "GREEN", "CYAN", "BLUE", "PINK", "MAGENTA", "GRAY"],
      },
    },
    required: ["id"],
  },
  async handler(args, burpClient) {
    const id = assertPositiveInt(args.id, "id", 1);
    return withMontoya(
      burpClient,
      "proxy_annotate_item",
      "uses PUT /v0.1/proxy/history/{id}/annotations",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.put<Record<string, unknown>>(
          `/v0.1/proxy/history/${id}/annotations`,
          {
            ...(args.notes !== undefined ? { notes: String(args.notes) } : {}),
            ...(args.highlight !== undefined ? { highlight: String(args.highlight) } : {}),
          }
        )),
      })
    );
  },
};

// ── Block 3: Active Extension WebSockets ───────────────────────────────────

const wsConnect: McpTool = {
  name: "ws_connect",
  description: "Open an active WebSocket connection through Burp's Montoya WebSockets API and start buffering incoming/outgoing messages.",
  inputSchema: {
    type: "object",
    properties: {
      url: { type: "string", description: "Target HTTP/HTTPS URL (or supply host/port/protocol/path)." },
      host: { type: "string", description: "Target hostname." },
      port: { type: "number", description: "Target port." },
      protocol: { type: "string", enum: ["http", "https"], description: "Upgrade protocol (https => wss)." },
      use_https: { type: "boolean" },
      path: { type: "string", description: "WebSocket path + query (default '/')." },
      raw_request: { type: "string", description: "Optional full custom HTTP Upgrade request." },
    },
    required: [],
  },
  async handler(args, burpClient) {
    return withMontoya(
      burpClient,
      "ws_connect",
      "uses POST /v0.1/websockets/connect",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.post<Record<string, unknown>>("/v0.1/websockets/connect", args)),
      })
    );
  },
};

const wsSend: McpTool = {
  name: "ws_send",
  description: "Send a text or base64-encoded binary frame on an open Burp extension WebSocket session.",
  inputSchema: {
    type: "object",
    properties: {
      session_id: { type: "string", description: "Session ID returned by ws_connect." },
      text: { type: "string", description: "UTF-8 text message payload." },
      binary_base64: { type: "string", description: "Base64-encoded binary message payload." },
    },
    required: ["session_id"],
  },
  async handler(args, burpClient) {
    const sid = String(args.session_id ?? "").trim();
    if (!sid) throw new Error("Invalid session_id.");
    return withMontoya(
      burpClient,
      "ws_send",
      "uses POST /v0.1/websockets/{id}/send",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.post<Record<string, unknown>>(
          `/v0.1/websockets/${encodeURIComponent(sid)}/send`,
          {
            ...(args.text !== undefined ? { text: String(args.text) } : {}),
            ...(args.binary_base64 !== undefined ? { binary_base64: String(args.binary_base64) } : {}),
          }
        )),
      })
    );
  },
};

const wsGetMessages: McpTool = {
  name: "ws_get_messages",
  description: "Read buffered text/binary messages from an active Burp extension WebSocket session.",
  inputSchema: {
    type: "object",
    properties: {
      session_id: { type: "string", description: "Session ID returned by ws_connect." },
      since: { type: "number", default: 0, description: "Return messages with seq > since (default 0)." },
      limit: { type: "number", default: 100, description: "Maximum number of messages to return (default 100)." },
      clear: { type: "boolean", default: false, description: "Clear buffered messages after reading." },
    },
    required: ["session_id"],
  },
  async handler(args, burpClient) {
    const sid = String(args.session_id ?? "").trim();
    if (!sid) throw new Error("Invalid session_id.");
    const since = assertNonNegativeInt(args.since, "since", 0);
    const limit = assertPositiveInt(args.limit, "limit", 100);
    return withMontoya(
      burpClient,
      "ws_get_messages",
      "uses GET /v0.1/websockets/{id}/messages",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.get<Record<string, unknown>>(
          `/v0.1/websockets/${encodeURIComponent(sid)}/messages`,
          { params: { since, limit, clear: args.clear === true ? "true" : "false" } }
        )),
      })
    );
  },
};

const wsManage: McpTool = {
  name: "ws_manage",
  description: "List active Burp extension WebSocket sessions or close one by session_id.",
  inputSchema: {
    type: "object",
    properties: {
      action: { type: "string", enum: ["list", "close"], default: "list", description: "list or close." },
      session_id: { type: "string", description: "Required when action='close'." },
    },
    required: [],
  },
  async handler(args, burpClient) {
    const action = String(args.action ?? "list").toLowerCase();
    if (action === "close") {
      const sid = String(args.session_id ?? "").trim();
      if (!sid) throw new Error("session_id is required when action='close'.");
      return withMontoya(
        burpClient,
        "ws_manage",
        "uses DELETE /v0.1/websockets/{id}",
        async () => ({
          mode: "burp-montoya-bridge",
          ...(await burpClient.delete<Record<string, unknown>>(
            `/v0.1/websockets/${encodeURIComponent(sid)}`
          )),
        })
      );
    }
    return withMontoya(
      burpClient,
      "ws_manage",
      "uses GET /v0.1/websockets",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.get<Record<string, unknown>>("/v0.1/websockets")),
      })
    );
  },
};

// ── Block 4: Native Pro Report, User Options & Shutdown ────────────────────

const scannerGenerateReport: McpTool = {
  name: "scanner_generate_report",
  description:
    "Generate Burp Suite Pro's native HTML or XML scan report directly via Montoya api.scanner().generateReport().",
  inputSchema: {
    type: "object",
    properties: {
      output_path: { type: "string", description: "Destination path for the HTML or XML report file." },
      format: { type: "string", enum: ["html", "xml"], default: "html", description: "Native report format." },
      host: { type: "string", description: "Optional host/URL substring filter." },
    },
    required: ["output_path"],
  },
  async handler(args, burpClient) {
    const outputPath = String(args.output_path ?? "").trim();
    if (!outputPath) throw new Error("output_path is required.");
    return withMontoya(
      burpClient,
      "scanner_generate_report",
      "uses POST /v0.1/scanner/report",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.post<Record<string, unknown>>("/v0.1/scanner/report", {
          output_path: outputPath,
          format: args.format === "xml" ? "xml" : "html",
          ...(args.host ? { host: String(args.host) } : {}),
        })),
      })
    );
  },
};

const burpUserOptions: McpTool = {
  name: "burp_user_options",
  description: "Export or update Burp Suite user-level options JSON via Montoya exportUserOptionsAsJson / importUserOptionsFromJson.",
  inputSchema: {
    type: "object",
    properties: {
      config: {
        type: "object",
        additionalProperties: true,
        description: "Omit to read user options; provide a JSON object to import/update.",
      },
    },
    required: [],
  },
  async handler(args, burpClient) {
    return withMontoya(
      burpClient,
      "burp_user_options",
      "uses GET/PUT /v0.1/burp/user_options",
      async () => {
        if (args.config !== undefined) {
          if (!args.config || typeof args.config !== "object" || Array.isArray(args.config)) {
            throw new Error("Invalid config: must be a JSON object.");
          }
          return {
            mode: "burp-montoya-bridge",
            ...(await burpClient.put<Record<string, unknown>>("/v0.1/burp/user_options", args.config)),
          };
        }
        return {
          mode: "burp-montoya-bridge",
          user_options: await burpClient.get<Record<string, unknown>>("/v0.1/burp/user_options"),
        };
      }
    );
  },
};

const burpShutdown: McpTool = {
  name: "burp_shutdown",
  description: "Gracefully shut down the running Burp Suite instance via Montoya api.burpSuite().shutdown().",
  inputSchema: {
    type: "object",
    properties: {
      prompt_user: {
        type: "boolean",
        default: false,
        description: "If true, pass ShutdownOptions.PROMPT_USER so Burp shows its confirmation dialog.",
      },
    },
    required: [],
  },
  async handler(args, burpClient) {
    return withMontoya(
      burpClient,
      "burp_shutdown",
      "uses POST /v0.1/burp/shutdown",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.post<Record<string, unknown>>("/v0.1/burp/shutdown", {
          prompt_user: args.prompt_user === true,
        })),
      })
    );
  },
};

export const POWER_TOOLS: McpTool[] = [
  httpSendNative,
  httpEngineBatch,
  cookiesList,
  cookiesSet,
  sitemapAddItem,
  scannerAddIssue,
  proxyAnnotateItem,
  wsConnect,
  wsSend,
  wsGetMessages,
  wsManage,
  scannerGenerateReport,
  burpUserOptions,
  burpShutdown,
];

export default POWER_TOOLS;
