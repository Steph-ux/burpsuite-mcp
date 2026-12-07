// ============================================================
// BurpSuite MCP – Shared Input Validation & Proxy Helpers
// Enforces strict boundaries for hosts, ports, URLs, limits,
// match/replace patterns, and Burp Proxy HTML error detection.
// ============================================================

export const VALID_MATCH_TYPES = [
  "request_header",
  "response_header",
  "request_body",
  "response_body",
  "request_first_line",
] as const;

/** Assert that `value` (or `defaultValue` when omitted) is a non-negative integer >= 0. */
export function assertNonNegativeInt(
  value: unknown,
  fieldName: string,
  defaultValue?: number
): number {
  if (value === undefined) {
    if (defaultValue !== undefined) return defaultValue;
    throw new Error(`Missing required integer field: ${fieldName}`);
  }
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    throw new Error(
      `Invalid ${fieldName} (${String(value)}): must be a non-negative integer >= 0.`
    );
  }
  return value;
}

/** Assert that `value` (or `defaultValue` when omitted) is an integer >= 1. */
export function assertPositiveInt(
  value: unknown,
  fieldName: string,
  defaultValue?: number
): number {
  if (value === undefined) {
    if (defaultValue !== undefined) return defaultValue;
    throw new Error(`Missing required integer field: ${fieldName}`);
  }
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1) {
    throw new Error(
      `Invalid ${fieldName} (${String(value)}): must be a positive integer >= 1.`
    );
  }
  return value;
}

/** Assert that `value` is a valid TCP port integer (1-65535). */
export function assertValidPort(value: unknown, fieldName = "port"): number {
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < 1 ||
    value > 65535
  ) {
    throw new Error(
      `Invalid ${fieldName} (${String(value)}): must be an integer between 1 and 65535.`
    );
  }
  return value;
}

/** Assert that `value` is a non-empty hostname or IP string. */
export function assertValidHost(value: unknown, fieldName = "host"): string {
  if (typeof value !== "string") {
    throw new Error(`Invalid ${fieldName}: expected a hostname or IP string.`);
  }
  const trimmed = value.trim();
  if (!trimmed || /[\s/?#]/.test(trimmed)) {
    throw new Error(
      `Invalid ${fieldName} ("${trimmed}"): must be a non-empty hostname or IP without whitespace or URL delimiters.`
    );
  }
  return trimmed;
}

/** Assert that `value` is a valid HTTP or HTTPS URL string and return its trimmed form. */
export function assertValidHttpUrl(value: unknown, fieldName = "url"): string {
  if (typeof value !== "string" || !value.trim()) {
    throw new Error(`Invalid ${fieldName}: must be a non-empty http:// or https:// URL.`);
  }
  const trimmed = value.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid ${fieldName} ("${trimmed}"): malformed URL.`);
  }
  if (
    (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
    !parsed.hostname
  ) {
    throw new Error(
      `Invalid ${fieldName} ("${trimmed}"): URL must use http:// or https:// and include a hostname.`
    );
  }
  return trimmed;
}

const BASIC_HTML_ENTITIES: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
};

function decodeBasicEntities(text: string): string {
  return text.replace(/&(#[xX][0-9a-fA-F]+|#[0-9]+|[a-zA-Z]+);/g, (m, ent: string) => {
    if (ent.startsWith("#x") || ent.startsWith("#X")) {
      const cp = parseInt(ent.slice(2), 16);
      return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    }
    if (ent.startsWith("#")) {
      const cp = parseInt(ent.slice(1), 10);
      return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    }
    return BASIC_HTML_ENTITIES[ent.toLowerCase()] ?? m;
  });
}

/**
 * Detect Burp Suite Proxy's synthetic HTTP 200 HTML error page when an upstream
 * host/port is unreachable (closed port, DNS error, TLS failure).
 */
export function detectBurpProxyError(
  statusCode: number,
  headers: Record<string, string>,
  body: string
): string | null {
  if (statusCode !== 200 || !body) return null;
  const ct = (headers["content-type"] ?? "").toLowerCase();
  if (!ct.includes("text/html")) return null;
  if (
    !body.includes("<title>Burp Suite</title>") ||
    !body.includes('<div class="title"><h1>Burp Suite</h1></div>')
  ) {
    return null;
  }
  const errMatch = body.match(/<h1>Error<\/h1>\s*<p>([\s\S]*?)<\/p>/i);
  if (!errMatch) return null;
  const detail = decodeBasicEntities(errMatch[1] ?? "")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return detail
    ? `Burp Proxy upstream error: ${detail}`
    : "Burp Proxy upstream error page returned";
}

/**
 * Safeguard MCP stdio transport framing (SDK caps lines at 10 MiB): ensure
 * serialized JSON responses stay safely below `maxBytes` (default 4 MiB).
 */
export function boundToolPayloadForTransport(
  result: unknown,
  maxBytes = 4 * 1024 * 1024
): { text: string; truncated: boolean; originalBytes: number } {
  const serialize = (val: unknown) =>
    typeof val === "string" ? val : JSON.stringify(val, null, 2);
  const rawText = serialize(result);
  const originalBytes = Buffer.byteLength(rawText, "utf8");
  if (originalBytes <= maxBytes) {
    return { text: rawText, truncated: false, originalBytes };
  }

  if (typeof result === "string") {
    const notice = `\n\n[Truncated from ${originalBytes} to <= ${maxBytes} bytes to fit MCP transport buffer]`;
    const budget = Math.max(0, maxBytes - Buffer.byteLength(notice, "utf8"));
    let cut = rawText.slice(0, budget);
    while (Buffer.byteLength(cut, "utf8") > budget) {
      cut = cut.slice(0, Math.floor(cut.length * 0.9));
    }
    return { text: cut + notice, truncated: true, originalBytes };
  }

  // Structural trim for object/array responses: shrink bulky arrays and strings until <= maxBytes
  const trimmed: Record<string, unknown> = Array.isArray(result)
    ? { items: result.slice(0, 50), total_items: result.length }
    : typeof result === "object" && result !== null
      ? { ...(result as Record<string, unknown>) }
      : { value: String(result) };

  // Drop duplicated event arrays first, then shrink list arrays and long string fields
  if ("issue_events" in trimmed) {
    delete trimmed.issue_events;
  }

  const listKeys = ["issues", "items", "messages", "findings", "endpoints", "results", "urls", "report"];
  let guard = 0;
  while (guard++ < 30) {
    trimmed.truncated = true;
    trimmed.original_bytes = originalBytes;
    trimmed.max_bytes = maxBytes;
    const candidate = serialize(trimmed);
    if (Buffer.byteLength(candidate, "utf8") <= maxBytes) {
      return { text: candidate, truncated: true, originalBytes };
    }
    let shrank = false;
    for (const k of listKeys) {
      const val = trimmed[k];
      if (Array.isArray(val) && val.length > 5) {
        trimmed[k] = val.slice(0, Math.max(5, Math.floor(val.length / 2)));
        shrank = true;
      } else if (typeof val === "string" && val.length > 4096) {
        trimmed[k] = val.slice(0, Math.floor(val.length / 2)) + "\n...[truncated]...";
        shrank = true;
      }
    }
    if (!shrank) break;
  }

  // Last-resort compact envelope guaranteed under maxBytes
  const fallback = serialize({
    truncated: true,
    original_bytes: originalBytes,
    max_bytes: maxBytes,
    summary:
      typeof trimmed.summary === "object" && trimmed.summary !== null
        ? trimmed.summary
        : undefined,
    message:
      "Response exceeded MCP transport safety limit; use pagination (limit/offset) or output_path.",
  });
  return { text: fallback, truncated: true, originalBytes };
}
