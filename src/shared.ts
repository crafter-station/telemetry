export const CRAFTER_HEADERS = {
  traceparent: "traceparent",
  tracestate: "tracestate",
  app: "x-crafter-app",
  release: "x-crafter-release",
  platform: "x-crafter-platform",
} as const;

export type CrafterPlatform =
  | "web"
  | "api"
  | "mcp"
  | "cli"
  | "expo-ios"
  | "expo-android"
  | "swift-ios"
  | "swift-macos";

export interface ParsedTraceparent {
  version: string;
  traceId: string;
  spanId: string;
  traceFlags: number;
  sampled: boolean;
}

const TRACEPARENT_RX =
  /^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;
const TRACESTATE_KEY_RX = /^[a-z0-9][_0-9a-z\-*/@]{0,255}$/;
const TRACESTATE_VALUE_RX =
  /^[\x20-\x2b\x2d-\x3c\x3e-\x7e]{0,255}[\x21-\x2b\x2d-\x3c\x3e-\x7e]$/;
const MAX_TRACESTATE_ENTRIES = 32;

const SENSITIVE_KEY_RX =
  /(authorization|proxy-authorization|cookie|set-cookie|token|secret|password|passwd|pwd|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|session[_-]?id|credential|jwt|bearer|x-api-key|x-auth-token|x-csrf-token|x-session-token)/i;
const SENSITIVE_QUERY_KEY_RX =
  /(token|secret|password|passwd|pwd|api[_-]?key|access[_-]?key|key|auth|bearer|jwt|cookie|session|signature|sig|credential)/i;
const BEARER_OR_BASIC_RX = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi;
const JWT_RX =
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
const KNOWN_SECRET_TOKEN_RX =
  /\b(?:sk_live_|sk_test_|rk_live_|rk_test_|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|xoxb-|xoxp-|xoxa-|xoxr-|AIza)[A-Za-z0-9_-]{10,}\b/g;

const REDACTED = "[REDACTED]";
const MAX_REDACT_DEPTH = 10;

export class W3CTraceState {
  constructor(private readonly entries: ReadonlyArray<[string, string]>) {}

  static parse(header: unknown): W3CTraceState | undefined {
    if (typeof header !== "string") return undefined;
    const entries: Array<[string, string]> = [];
    for (const member of header.split(",")) {
      const sep = member.indexOf("=");
      if (sep === -1) continue;
      const key = member.slice(0, sep).trim();
      const value = member.slice(sep + 1).trim();
      if (TRACESTATE_KEY_RX.test(key) && TRACESTATE_VALUE_RX.test(value)) {
        entries.push([key, value]);
      }
    }
    if (entries.length === 0 || entries.length > MAX_TRACESTATE_ENTRIES) {
      return undefined;
    }
    return new W3CTraceState(entries);
  }

  get(key: string): string | undefined {
    return this.entries.find(([k]) => k === key)?.[1];
  }

  set(key: string, value: string): W3CTraceState {
    return new W3CTraceState([
      [key, value],
      ...this.entries.filter(([k]) => k !== key),
    ]);
  }

  unset(key: string): W3CTraceState {
    return new W3CTraceState(this.entries.filter(([k]) => k !== key));
  }

  serialize(): string {
    return this.entries.map(([k, v]) => `${k}=${v}`).join(",");
  }
}

export function parseTraceparent(
  header: unknown,
): ParsedTraceparent | undefined {
  if (typeof header !== "string") return undefined;
  const match = TRACEPARENT_RX.exec(header.trim());
  if (!match) return undefined;
  const [, version, traceId, spanId, flags] = match;
  if (!version || !traceId || !spanId || !flags) return undefined;
  if (version === "ff" || /^0+$/.test(traceId) || /^0+$/.test(spanId)) {
    return undefined;
  }
  const traceFlags = Number.parseInt(flags, 16);
  return {
    version,
    traceId,
    spanId,
    traceFlags,
    sampled: (traceFlags & 0x01) === 1,
  };
}

function randomNonZeroHex(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  let allZero = true;
  while (allZero) {
    if (
      typeof globalThis.crypto !== "undefined" &&
      typeof globalThis.crypto.getRandomValues === "function"
    ) {
      globalThis.crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < byteLength; i++) {
        bytes[i] = Math.floor(Math.random() * 256);
      }
    }
    allZero = bytes.every((b) => b === 0);
  }
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

export function createTraceparent(sampled = true): string {
  const traceId = randomNonZeroHex(16);
  const spanId = randomNonZeroHex(8);
  const flags = sampled ? "01" : "00";
  return `00-${traceId}-${spanId}-${flags}`;
}

export function redactString(input: string): string {
  return input
    .replace(BEARER_OR_BASIC_RX, "$1 [REDACTED]")
    .replace(JWT_RX, REDACTED)
    .replace(KNOWN_SECRET_TOKEN_RX, REDACTED);
}

function redactValueInternal(
  value: unknown,
  seen: WeakSet<object>,
  depth: number,
): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === "string") return redactString(value);
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (typeof value === "bigint") return value.toString();
  if (value instanceof Date) return value.toISOString();
  if (typeof value !== "object") return undefined;

  if (depth >= MAX_REDACT_DEPTH) return "[MaxDepth]";
  if (seen.has(value)) return "[Circular]";
  seen.add(value);

  try {
    if (Array.isArray(value)) {
      return value.map((item) => redactValueInternal(item, seen, depth + 1));
    }

    if (value instanceof Error) {
      const result: Record<string, unknown> = {
        name: value.name,
        message: redactString(value.message),
      };
      if (value.stack) {
        result.stack = redactString(value.stack);
      }
      return result;
    }

    const out: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value)) {
      if (SENSITIVE_KEY_RX.test(key)) {
        out[key] = REDACTED;
      } else {
        out[key] = redactValueInternal(entry, seen, depth + 1);
      }
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

export function redactRecord(value: unknown): unknown {
  return redactValueInternal(value, new WeakSet<object>(), 0);
}

function redactQueryLikeString(raw: string): string {
  return raw.replace(
    /([?&#])([^=&#]+)=([^&#]*)/g,
    (full, sep: string, key: string) =>
      SENSITIVE_QUERY_KEY_RX.test(key) ? `${sep}${key}=REDACTED` : full,
  );
}

export function redactUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";

  const isAbsolute = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed);
  try {
    const parsed = isAbsolute
      ? new URL(trimmed)
      : new URL(trimmed, "http://crafter.invalid");

    if (parsed.username || parsed.password) {
      parsed.username = "";
      parsed.password = "";
    }

    for (const key of [...parsed.searchParams.keys()]) {
      if (SENSITIVE_QUERY_KEY_RX.test(key)) {
        parsed.searchParams.set(key, "REDACTED");
      } else {
        const vals = parsed.searchParams.getAll(key);
        const sanitized = vals.map((v) => redactString(v));
        if (sanitized.some((v, idx) => v !== vals[idx])) {
          parsed.searchParams.delete(key);
          for (const v of sanitized) {
            parsed.searchParams.append(key, v);
          }
        }
      }
    }

    if (parsed.hash) {
      parsed.hash = redactQueryLikeString(redactString(parsed.hash));
    }

    if (isAbsolute) {
      return parsed.toString();
    }
    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return redactQueryLikeString(redactString(trimmed));
  }
}

export function isPlainObject(
  value: unknown,
): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
