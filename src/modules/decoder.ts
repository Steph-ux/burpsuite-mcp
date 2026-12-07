// ============================================================
// BurpSuite MCP – Decoder Module
// Mirrors BurpSuite's Decoder tab (encode, decode, smart auto-detect,
// JWT inspection, gzip+base64, and cryptographic hashes).
// ============================================================

import { createHash } from "node:crypto";
import { gunzipSync, gzipSync } from "node:zlib";
import type { BurpClient } from "../utils/burp-client.js";

export type EncodeFormat =
  | "base64"
  | "base64url"
  | "url"
  | "url_all"
  | "html"
  | "hex"
  | "unicode_escape"
  | "gzip_base64";

export type DecodeFormat = EncodeFormat | "jwt" | "auto";
export type OutputEncoding = "utf8" | "hex" | "base64";
export type HashAlgorithm = "md5" | "sha1" | "sha256" | "sha512";

const VALID_OUTPUT_ENCODINGS: readonly OutputEncoding[] = ["utf8", "hex", "base64"];
const strictUtf8 = new TextDecoder("utf-8", { fatal: true });

function formatDecodedBuffer(
  buf: Buffer,
  outputEncoding: OutputEncoding
): { output: string; lossy_utf8: boolean; byte_length: number; hex?: string } {
  if (outputEncoding === "hex") {
    return { output: buf.toString("hex"), lossy_utf8: false, byte_length: buf.length };
  }
  if (outputEncoding === "base64") {
    return { output: buf.toString("base64"), lossy_utf8: false, byte_length: buf.length };
  }
  try {
    return {
      output: strictUtf8.decode(buf),
      lossy_utf8: false,
      byte_length: buf.length,
    };
  } catch {
    return {
      output: buf.toString("utf8"),
      lossy_utf8: true,
      byte_length: buf.length,
      hex: buf.toString("hex"),
    };
  }
}

const HTML_ENCODE_MAP: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

const HTML_NAMED_DECODE: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: "\u00a0",
};

const VALID_ENCODE_FORMATS: readonly EncodeFormat[] = [
  "base64",
  "base64url",
  "url",
  "url_all",
  "html",
  "hex",
  "unicode_escape",
  "gzip_base64",
];

const VALID_DECODE_FORMATS: readonly DecodeFormat[] = [
  "auto",
  ...VALID_ENCODE_FORMATS,
  "jwt",
];

const VALID_HASH_ALGORITHMS: readonly HashAlgorithm[] = [
  "md5",
  "sha1",
  "sha256",
  "sha512",
];

function decodeStrictBase64Alphabet(
  input: string,
  alphabetRegex: RegExp,
  encoding: "base64" | "base64url"
): Buffer {
  const compact = input.trim();
  if (compact.length === 0) return Buffer.alloc(0);
  if (!alphabetRegex.test(compact)) {
    throw new Error(`Invalid ${encoding} input: contains invalid characters.`);
  }
  if (compact.includes("=")) {
    if (compact.length % 4 !== 0) {
      throw new Error(`Invalid ${encoding} input: malformed padding length.`);
    }
  } else if (compact.length % 4 === 1) {
    throw new Error(`Invalid ${encoding} input: invalid encoded length.`);
  }
  const normalized =
    encoding === "base64url"
      ? compact.replace(/-/g, "+").replace(/_/g, "/")
      : compact;
  const padLen = (4 - (normalized.length % 4)) % 4;
  return Buffer.from(normalized + "=".repeat(padLen), "base64");
}

function encodeBase64Url(buf: Buffer): string {
  return buf
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function decodeBase64(input: string): Buffer {
  return decodeStrictBase64Alphabet(input, /^[A-Za-z0-9+/]*={0,2}$/, "base64");
}

function decodeBase64Url(input: string): Buffer {
  return decodeStrictBase64Alphabet(input, /^[A-Za-z0-9_-]*={0,2}$/, "base64url");
}

function encodeValue(input: string, format: EncodeFormat): string {
  if (typeof input !== "string") {
    throw new Error("Invalid input: expected a string.");
  }
  switch (format) {
    case "base64":
      return Buffer.from(input, "utf8").toString("base64");
    case "base64url":
      return encodeBase64Url(Buffer.from(input, "utf8"));
    case "url":
      return encodeURIComponent(input);
    case "url_all":
      return Array.from(Buffer.from(input, "utf8"))
        .map((b) => `%${b.toString(16).padStart(2, "0")}`)
        .join("");
    case "html":
      return input.replace(/[&<>"']/g, (ch) => HTML_ENCODE_MAP[ch] ?? ch);
    case "hex":
      return Buffer.from(input, "utf8").toString("hex");
    case "unicode_escape": {
      // Iterate UTF-16 code units so surrogate pairs (non-BMP emoji/chars) emit \uXXXX\uYYYY cleanly
      let out = "";
      for (let i = 0; i < input.length; i++) {
        out += `\\u${input.charCodeAt(i).toString(16).padStart(4, "0")}`;
      }
      return out;
    }
    case "gzip_base64":
      return gzipSync(Buffer.from(input, "utf8")).toString("base64");
    default:
      throw new Error(
        `Unsupported encode format ("${String(format)}"): expected one of ${VALID_ENCODE_FORMATS.join(", ")}.`
      );
  }
}

function decodeHtmlEntities(input: string): string {
  return input.replace(/&(#[xX][0-9a-fA-F]+|#[0-9]+|[a-zA-Z]+);/g, (full, entity: string) => {
    if (entity.startsWith("#x") || entity.startsWith("#X")) {
      const cp = parseInt(entity.slice(2), 16);
      return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
    }
    if (entity.startsWith("#")) {
      const cp = parseInt(entity.slice(1), 10);
      return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
    }
    return HTML_NAMED_DECODE[entity.toLowerCase()] ?? full;
  });
}

function decodeJwt(token: string): Record<string, unknown> {
  const parts = token.trim().split(".");
  if (parts.length < 2 || parts.length > 3) {
    throw new Error("Invalid JWT format: expected 2 or 3 dot-separated segments.");
  }
  const headerRaw = decodeBase64Url(parts[0]!).toString("utf8");
  const payloadRaw = decodeBase64Url(parts[1]!).toString("utf8");

  let header: unknown;
  let payload: unknown;
  try {
    header = JSON.parse(headerRaw);
    payload = JSON.parse(payloadRaw);
  } catch {
    throw new Error("JWT header or payload is not valid JSON.");
  }

  const exp =
    payload && typeof payload === "object" && typeof (payload as Record<string, unknown>).exp === "number"
      ? new Date(((payload as Record<string, unknown>).exp as number) * 1000).toISOString()
      : undefined;

  return {
    header,
    payload,
    signature_present: Boolean(parts[2]),
    ...(exp ? { expires_at: exp } : {}),
  };
}

function detectFormat(input: string): Exclude<DecodeFormat, "auto" | "url_all"> {
  const trimmed = input.trim();
  if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(trimmed)) {
    try {
      decodeJwt(trimmed);
      return "jwt";
    } catch {
      /* not a valid JWT */
    }
  }
  if (/^H4sI[A-Za-z0-9+/=]+$/.test(trimmed)) return "gzip_base64";
  if (/%[0-9a-fA-F]{2}/.test(trimmed)) return "url";
  if (/\\u(?:[0-9a-fA-F]{4}|\{[0-9a-fA-F]+\})/.test(trimmed)) return "unicode_escape";
  if (/&(?:#x[0-9a-fA-F]+|#[0-9]+|amp|lt|gt|quot|apos|nbsp);/i.test(trimmed)) return "html";
  const cleanedHex = trimmed.replace(/(?:0x|\\x|\s+)/gi, "");
  if (cleanedHex.length >= 4 && cleanedHex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(cleanedHex)) {
    return "hex";
  }
  if (/^[A-Za-z0-9_-]{8,}$/.test(trimmed) && (trimmed.includes("-") || trimmed.includes("_"))) {
    return "base64url";
  }
  return "base64";
}

function decodeValue(
  input: string,
  format: DecodeFormat,
  outputEncoding: OutputEncoding = "utf8"
): {
  detected_format: string;
  output: unknown;
  lossy_utf8?: boolean;
  byte_length?: number;
  hex?: string;
} {
  if (typeof input !== "string") {
    throw new Error("Invalid input: expected a string.");
  }
  if (!VALID_DECODE_FORMATS.includes(format)) {
    throw new Error(
      `Unsupported decode format ("${String(format)}"): expected one of ${VALID_DECODE_FORMATS.join(", ")}.`
    );
  }
  if (!VALID_OUTPUT_ENCODINGS.includes(outputEncoding)) {
    throw new Error(
      `Unsupported output_encoding ("${String(outputEncoding)}"): expected one of ${VALID_OUTPUT_ENCODINGS.join(", ")}.`
    );
  }
  const effective = format === "auto" ? detectFormat(input) : format;

  switch (effective) {
    case "jwt":
      return { detected_format: "jwt", output: decodeJwt(input) };
    case "base64": {
      const formatted = formatDecodedBuffer(decodeBase64(input), outputEncoding);
      return { detected_format: "base64", ...formatted };
    }
    case "base64url": {
      const formatted = formatDecodedBuffer(decodeBase64Url(input), outputEncoding);
      return { detected_format: "base64url", ...formatted };
    }
    case "url":
    case "url_all":
      return {
        detected_format: effective,
        output: decodeURIComponent(input.replace(/\+/g, " ")),
        lossy_utf8: false,
      };
    case "html":
      return { detected_format: "html", output: decodeHtmlEntities(input), lossy_utf8: false };
    case "hex": {
      const clean = input.replace(/(?:0x|\\x|\s+)/gi, "");
      if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
        throw new Error("Invalid hex input.");
      }
      const formatted = formatDecodedBuffer(Buffer.from(clean, "hex"), outputEncoding);
      return { detected_format: "hex", ...formatted };
    }
    case "unicode_escape":
      return {
        detected_format: "unicode_escape",
        output: input.replace(/\\u(?:\{([0-9a-fA-F]+)\}|([0-9a-fA-F]{4}))/g, (full, braced?: string, quad?: string) => {
          if (braced !== undefined) {
            const cp = parseInt(braced, 16);
            return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
          }
          return String.fromCharCode(parseInt(quad!, 16));
        }),
        lossy_utf8: false,
      };
    case "gzip_base64": {
      const raw = decodeBase64(input);
      const formatted = formatDecodedBuffer(gunzipSync(raw), outputEncoding);
      return { detected_format: "gzip_base64", ...formatted };
    }
  }
}

export const DECODER_TOOLS = [
  {
    name: "decoder_encode",
    description:
      "Encode a string using Burp Decoder formats: base64, base64url, url, url_all (hex-encode every byte), html, hex, unicode_escape, or gzip_base64.",
    inputSchema: {
      type: "object",
      properties: {
        input: { type: "string", description: "Plain text input to encode." },
        format: {
          type: "string",
          enum: [
            "base64",
            "base64url",
            "url",
            "url_all",
            "html",
            "hex",
            "unicode_escape",
            "gzip_base64",
          ],
          description: "Target encoding format.",
        },
      },
      required: ["input", "format"],
    },
    handler: async (
      args: { input: string; format: EncodeFormat },
      _burpClient?: BurpClient
    ) => {
      const output = encodeValue(args.input, args.format);
      return {
        format: args.format,
        input_length: args.input.length,
        output_length: output.length,
        output,
      };
    },
  },
  {
    name: "decoder_decode",
    description:
      "Decode an encoded string (base64, base64url, url, html, hex, unicode_escape, gzip_base64, jwt, or auto-detect). " +
      "Supports output_encoding ('utf8', 'hex', 'base64') and flags lossy_utf8:true with raw hex when decoded bytes are not valid UTF-8.",
    inputSchema: {
      type: "object",
      properties: {
        input: { type: "string", description: "Encoded string or JWT token to decode." },
        format: {
          type: "string",
          enum: [
            "auto",
            "base64",
            "base64url",
            "url",
            "url_all",
            "html",
            "hex",
            "unicode_escape",
            "gzip_base64",
            "jwt",
          ],
          default: "auto",
          description: "Decoding format (default: auto).",
        },
        output_encoding: {
          type: "string",
          enum: ["utf8", "hex", "base64"],
          default: "utf8",
          description: "Output representation for binary decoders (default: utf8).",
        },
      },
      required: ["input"],
    },
    handler: async (
      args: { input: string; format?: DecodeFormat; output_encoding?: OutputEncoding },
      _burpClient?: BurpClient
    ) => {
      const format = args.format ?? "auto";
      const outputEncoding = args.output_encoding ?? "utf8";
      const { detected_format, output, lossy_utf8, byte_length, hex } = decodeValue(
        args.input,
        format,
        outputEncoding
      );
      return {
        requested_format: format,
        detected_format,
        output_encoding: outputEncoding,
        output,
        ...(lossy_utf8 !== undefined ? { lossy_utf8 } : {}),
        ...(byte_length !== undefined ? { byte_length } : {}),
        ...(hex !== undefined ? { hex } : {}),
      };
    },
  },
  {
    name: "decoder_hash",
    description:
      "Compute a cryptographic hash digest (md5, sha1, sha256, sha512) of an input string.",
    inputSchema: {
      type: "object",
      properties: {
        input: { type: "string", description: "Input text to hash (UTF-8)." },
        algorithm: {
          type: "string",
          enum: ["md5", "sha1", "sha256", "sha512"],
          default: "sha256",
          description: "Hash algorithm (default: sha256).",
        },
      },
      required: ["input"],
    },
    handler: async (
      args: { input: string; algorithm?: HashAlgorithm },
      _burpClient?: BurpClient
    ) => {
      if (typeof args.input !== "string") {
        throw new Error("Invalid input: expected a string.");
      }
      const algorithm = args.algorithm ?? "sha256";
      if (!VALID_HASH_ALGORITHMS.includes(algorithm)) {
        throw new Error(
          `Unsupported hash algorithm ("${String(algorithm)}"): expected one of ${VALID_HASH_ALGORITHMS.join(", ")}.`
        );
      }
      const digest = createHash(algorithm).update(args.input, "utf8").digest("hex");
      return {
        algorithm,
        input_length: args.input.length,
        digest_hex: digest,
      };
    },
  },
];
