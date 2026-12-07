// ============================================================
// BurpSuite MCP – Pro & Montoya Bridge Exclusive Tools
// Wraps Collaborator OAST, Intruder/Organizer UI integration,
// WebSocket proxy history, BChecks, Bambda, and Task Engine.
// ============================================================

import { BurpClient } from "../utils/burp-client.js";
import { getLocalHistoryItem } from "../utils/local-store.js";
import {
  assertPositiveInt,
  assertValidHost,
  assertValidHttpUrl,
  assertValidPort,
} from "../utils/validation.js";

interface McpTool {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  handler: (args: Record<string, unknown>, burpClient: BurpClient) => Promise<unknown>;
}

function proRequiredNotice(toolName: string, detail: string) {
  return {
    supported: false,
    mode: "pro-bridge-required",
    tool: toolName,
    message:
      `${toolName} requires BurpSuite Pro with the Full Pro Bridge extension loaded ` +
      `(burp-extension/burpsuite-mcp-bridge.jar recommended; ${detail}).`,
  };
}

async function withProBridge<T>(
  burpClient: BurpClient,
  toolName: string,
  detail: string,
  fn: () => Promise<T>
): Promise<T | ReturnType<typeof proRequiredNotice>> {
  return burpClient.withRestFallback(
    async () => {
      try {
        return await fn();
      } catch (err) {
        if (err instanceof Error && /^BurpClient \[(404|501)\]/.test(err.message)) {
          return {
            ...proRequiredNotice(toolName, detail),
            bridge_response: err.message,
          };
        }
        throw err;
      }
    },
    () => proRequiredNotice(toolName, detail)
  );
}

const collaboratorGeneratePayload: McpTool = {
  name: "collaborator_generate_payload",
  description:
    "Generate a Burp Collaborator OAST payload domain for out-of-band testing " +
    "(blind SSRF, XXE, OOB SQLi, command injection). Requires Burp Pro + Bridge.",
  inputSchema: {
    type: "object",
    properties: {
      custom_data: {
        type: "string",
        description:
          "Optional identifier encoded into the Montoya Collaborator payload " +
          "(strictly 1-16 ASCII alphanumeric characters [A-Za-z0-9], no hyphens or symbols).",
      },
      secret_key: {
        type: "string",
        description: "Optional Collaborator client secret key to restore an existing polling session.",
      },
    },
    required: [],
  },
  async handler(args, burpClient) {
    if (args.custom_data !== undefined) {
      if (typeof args.custom_data !== "string" || !/^[A-Za-z0-9]{1,16}$/.test(args.custom_data)) {
        throw new Error(
          `Invalid custom_data ("${String(args.custom_data)}"): Montoya Collaborator requires strictly 1-16 ASCII alphanumeric characters [A-Za-z0-9] (no hyphens or symbols).`
        );
      }
    }
    return withProBridge(
      burpClient,
      "collaborator_generate_payload",
      "uses /v0.1/collaborator/generate",
      async () => ({
        mode: "burp-pro-bridge",
        ...(await burpClient.post<Record<string, unknown>>("/v0.1/collaborator/generate", {
          custom_data: args.custom_data,
          secret_key: args.secret_key,
        })),
      })
    );
  },
};

const collaboratorPollInteractions: McpTool = {
  name: "collaborator_poll_interactions",
  description:
    "Poll Burp Collaborator for received DNS, HTTP, and SMTP out-of-band interactions.",
  inputSchema: {
    type: "object",
    properties: {
      interaction_id: {
        type: "string",
        description: "Optional Collaborator interaction ID returned by collaborator_generate_payload to filter results.",
      },
      secret_key: {
        type: "string",
        description: "Optional Collaborator client secret key from a previous session.",
      },
    },
    required: [],
  },
  async handler(args, burpClient) {
    return withProBridge(
      burpClient,
      "collaborator_poll_interactions",
      "uses /v0.1/collaborator/interactions",
      async () => ({
        mode: "burp-pro-bridge",
        ...(await burpClient.get<Record<string, unknown>>("/v0.1/collaborator/interactions", {
          params: {
            ...(args.interaction_id ? { interaction_id: String(args.interaction_id) } : {}),
            ...(args.secret_key ? { secret_key: String(args.secret_key) } : {}),
          },
        })),
      })
    );
  },
};

/** Validate optional target routing fields and ensure request content is provided for UI handoffs. */
function validateUiTransferArgs(
  args: Record<string, unknown>,
  allowPathOnly = false
): void {
  if (args.host !== undefined) {
    assertValidHost(args.host, "host");
  }
  if (args.port !== undefined) {
    assertValidPort(args.port, "port");
  }
  if (args.url !== undefined) {
    assertValidHttpUrl(args.url, "url");
  }
  if (
    args.protocol !== undefined &&
    args.protocol !== "http" &&
    args.protocol !== "https"
  ) {
    throw new Error(
      `Invalid protocol (${String(args.protocol)}): must be "http" or "https".`
    );
  }
  const hasContent =
    args.proxy_history_id !== undefined ||
    (typeof args.request_template === "string" && args.request_template.trim().length > 0) ||
    (typeof args.request === "string" && args.request.trim().length > 0) ||
    (typeof args.url === "string" && args.url.trim().length > 0) ||
    (allowPathOnly && typeof args.path === "string" && args.path.trim().length > 0);
  if (!hasContent) {
    throw new Error(
      "Missing request content: provide proxy_history_id, request_template, request, or url."
    );
  }
}

const burpSendToIntruder: McpTool = {
  name: "burp_send_to_intruder",
  description:
    "Load a request template into a Burp Intruder UI tab (no network traffic is transmitted and target reachability is not verified). " +
    "Supports lookup by proxy_history_id or a raw request_template with §marker§ payload insertion positions.",
  inputSchema: {
    type: "object",
    properties: {
      proxy_history_id: {
        type: "number",
        description: "Optional proxy history item ID to send to Intruder.",
      },
      host: { type: "string", description: "Target hostname (required if proxy_history_id omitted and url omitted)." },
      port: { type: "number", description: "Target port (1-65535; defaults to 443 for https, 80 for http)." },
      protocol: { type: "string", enum: ["http", "https"], description: "Target protocol." },
      url: { type: "string", description: "Target URL (alternative to host/port/protocol)." },
      request_template: {
        type: "string",
        description: "Raw HTTP request, optionally containing §payload§ markers converted to Intruder insertion points.",
      },
      tab_name: { type: "string", description: "Optional Intruder tab title (default 'MCP')." },
    },
    required: [],
  },
  async handler(args, burpClient) {
    validateUiTransferArgs(args);
    return withProBridge(
      burpClient,
      "burp_send_to_intruder",
      "uses /v0.1/intruder",
      async () => {
        let payload: Record<string, unknown> = {
          host: args.host,
          port: args.port,
          protocol: args.protocol,
          url: args.url,
          request_template: args.request_template,
          tab_name: args.tab_name ?? "MCP",
        };
        if (args.proxy_history_id !== undefined && !args.request_template) {
          const id = assertPositiveInt(args.proxy_history_id, "proxy_history_id");
          const item = (await burpClient.get<Record<string, unknown>>(
            `/v0.1/proxy/history/${id}`
          ).catch(() => getLocalHistoryItem(id))) as Record<string, unknown> | undefined;
          if (!item) {
            return { queued_to_ui: false, network_sent: false, error: `Proxy history item ${id} not found` };
          }
          payload = {
            host: item.host,
            port: item.port,
            protocol: item.protocol,
            request: item,
            tab_name: args.tab_name ?? `MCP #${id}`,
          };
        }
        return {
          mode: "burp-pro-bridge",
          ...(await burpClient.post<Record<string, unknown>>("/v0.1/intruder", payload)),
        };
      }
    );
  },
};

const burpSendToOrganizer: McpTool = {
  name: "burp_send_to_organizer",
  description:
    "Load a captured proxy item or custom request/response pair into Burp Suite Organizer UI (Montoya bridge; no network traffic is transmitted).",
  inputSchema: {
    type: "object",
    properties: {
      proxy_history_id: { type: "number", description: "Proxy history item ID to send to Organizer." },
      url: { type: "string", description: "Target URL when sending a custom request." },
      host: { type: "string", description: "Target host." },
      port: { type: "number", description: "Target port (1-65535)." },
      protocol: { type: "string", enum: ["http", "https"] },
      request: { type: "string", description: "Raw HTTP request string." },
      response: { type: "string", description: "Optional raw HTTP response string." },
    },
    required: [],
  },
  async handler(args, burpClient) {
    validateUiTransferArgs(args, true);
    if (args.proxy_history_id !== undefined) {
      assertPositiveInt(args.proxy_history_id, "proxy_history_id");
    }
    return withProBridge(
      burpClient,
      "burp_send_to_organizer",
      "uses /v0.1/organizer (Montoya JAR bridge)",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.post<Record<string, unknown>>("/v0.1/organizer", args)),
      })
    );
  },
};

const organizerListItems: McpTool = {
  name: "organizer_list_items",
  description:
    "List HTTP items stored in Burp Suite Organizer along with their status and notes (Montoya bridge).",
  inputSchema: {
    type: "object",
    properties: {
      limit: { type: "number", description: "Maximum number of Organizer items to return." },
    },
    required: [],
  },
  async handler(args, burpClient) {
    const limit = args.limit !== undefined ? assertPositiveInt(args.limit, "limit") : undefined;
    return withProBridge(
      burpClient,
      "organizer_list_items",
      "uses /v0.1/organizer (Montoya JAR bridge)",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.get<Record<string, unknown>>("/v0.1/organizer", {
          params: limit !== undefined ? { limit } : undefined,
        })),
      })
    );
  },
};

const proxyGetWebsockets: McpTool = {
  name: "proxy_get_websockets",
  description:
    "Retrieve captured WebSocket frames from Burp Proxy WebSocket history (Montoya bridge).",
  inputSchema: {
    type: "object",
    properties: {
      limit: { type: "number", description: "Maximum number of WebSocket messages to return." },
      filter: { type: "string", description: "Optional substring filter matched against URL or payload." },
      direction: {
        type: "string",
        enum: ["CLIENT_TO_SERVER", "SERVER_TO_CLIENT"],
        description: "Optional frame direction filter.",
      },
    },
    required: [],
  },
  async handler(args, burpClient) {
    const limit = args.limit !== undefined ? assertPositiveInt(args.limit, "limit") : undefined;
    return withProBridge(
      burpClient,
      "proxy_get_websockets",
      "uses /v0.1/proxy/websockets (Montoya JAR bridge)",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.get<Record<string, unknown>>("/v0.1/proxy/websockets", {
          params: {
            ...(limit !== undefined ? { limit } : {}),
            ...(args.filter ? { filter: String(args.filter) } : {}),
            ...(args.direction ? { direction: String(args.direction) } : {}),
          },
        })),
      })
    );
  },
};

const scannerImportBcheck: McpTool = {
  name: "scanner_import_bcheck",
  description:
    "Import a custom BCheck scan script directly into Burp Suite Pro's Scanner (Montoya bridge).",
  inputSchema: {
    type: "object",
    properties: {
      script: { type: "string", description: "Full BCheck definition source text." },
      enabled: { type: "boolean", default: true, description: "Whether the imported BCheck is immediately enabled." },
    },
    required: ["script"],
  },
  async handler(args, burpClient) {
    return withProBridge(
      burpClient,
      "scanner_import_bcheck",
      "uses /v0.1/scanner/bchecks (Montoya JAR bridge)",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.post<Record<string, unknown>>("/v0.1/scanner/bchecks", {
          script: args.script,
          enabled: args.enabled ?? true,
        })),
      })
    );
  },
};

const VALID_BAMBDA_FUNCTIONS = [
  "VIEW_FILTER",
  "CUSTOM_ACTION",
  "CUSTOM_COLUMN",
  "MATCH_AND_REPLACE",
] as const;

const burpImportBambda: McpTool = {
  name: "burp_import_bambda",
  description:
    "Import a Bambda script directly into Burp Suite via the Montoya bridge. " +
    "Accepts either raw Java Bambda source (auto-wrapped in Burp's YAML .bambda manifest using name/function/location) " +
    "or a complete .bambda YAML manifest containing id, name, function, location, and source.",
  inputSchema: {
    type: "object",
    properties: {
      script: {
        type: "string",
        description: "Java Bambda body source (or complete .bambda YAML manifest).",
      },
      name: {
        type: "string",
        description: "Display name for the Bambda in Burp Library (default: 'MCP Bambda').",
      },
      function: {
        type: "string",
        description:
          "Bambda function type (default: 'VIEW_FILTER', e.g. VIEW_FILTER, CUSTOM_ACTION, CUSTOM_COLUMN, MATCH_AND_REPLACE).",
      },
      location: {
        type: "string",
        description:
          "Target Burp UI location (default: 'PROXY_HTTP_HISTORY', e.g. PROXY_HTTP_HISTORY, REPEATER, LOGGER, SITEMAP).",
      },
      id: {
        type: "string",
        description: "Optional UUID for updating/replacing an existing Bambda.",
      },
    },
    required: ["script"],
  },
  async handler(args, burpClient) {
    if (typeof args.script !== "string" || !args.script.trim()) {
      throw new Error("Invalid script: must be a non-empty string.");
    }
    if (
      args.function !== undefined &&
      (typeof args.function !== "string" ||
        (!VALID_BAMBDA_FUNCTIONS.includes(
          args.function as (typeof VALID_BAMBDA_FUNCTIONS)[number]
        ) &&
          !/^[A-Z0-9_]+$/.test(args.function)))
    ) {
      throw new Error(`Invalid Bambda function ("${String(args.function)}").`);
    }
    return withProBridge(
      burpClient,
      "burp_import_bambda",
      "uses /v0.1/bambda (Montoya JAR bridge)",
      async () => ({
        mode: "burp-montoya-bridge",
        ...(await burpClient.post<Record<string, unknown>>("/v0.1/bambda", {
          script: args.script,
          ...(args.name !== undefined ? { name: String(args.name) } : {}),
          ...(args.function !== undefined ? { function: String(args.function) } : {}),
          ...(args.location !== undefined ? { location: String(args.location) } : {}),
          ...(args.id !== undefined ? { id: String(args.id) } : {}),
        })),
      })
    );
  },
};

const burpTaskEngine: McpTool = {
  name: "burp_task_engine",
  description:
    "Inspect or set Burp Suite's global Task Execution Engine state (RUNNING or PAUSED) via Montoya bridge.",
  inputSchema: {
    type: "object",
    properties: {
      state: {
        type: "string",
        enum: ["RUNNING", "PAUSED"],
        description: "Omit to read current state; pass RUNNING or PAUSED to update.",
      },
    },
    required: [],
  },
  async handler(args, burpClient) {
    return withProBridge(
      burpClient,
      "burp_task_engine",
      "uses /v0.1/burp/task_engine (Montoya JAR bridge)",
      async () => {
        if (args.state) {
          return {
            mode: "burp-montoya-bridge",
            ...(await burpClient.post<Record<string, unknown>>("/v0.1/burp/task_engine", {
              state: String(args.state),
            })),
          };
        }
        return {
          mode: "burp-montoya-bridge",
          ...(await burpClient.get<Record<string, unknown>>("/v0.1/burp/task_engine")),
        };
      }
    );
  },
};

export const PRO_TOOLS: McpTool[] = [
  collaboratorGeneratePayload,
  collaboratorPollInteractions,
  burpSendToIntruder,
  burpSendToOrganizer,
  organizerListItems,
  proxyGetWebsockets,
  scannerImportBcheck,
  burpImportBambda,
  burpTaskEngine,
];

export default PRO_TOOLS;
