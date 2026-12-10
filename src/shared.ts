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

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA256_BLOCK_SIZE = 64;
const SHA256_DIGEST_SIZE = 32;
const HMAC_INNER_PAD = 0x36;
const HMAC_OUTER_PAD = 0x5c;

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

export function sha256Bytes(input: Uint8Array): Uint8Array {
  const bitLen = input.length * 8;
  const paddedLen = Math.ceil((input.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(input);
  padded[input.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const w15 = w[i - 15] ?? 0;
      const w2 = w[i - 2] ?? 0;
      const s0 =
        ((w15 >>> 7) | (w15 << 25)) ^
        ((w15 >>> 18) | (w15 << 14)) ^
        (w15 >>> 3);
      const s1 =
        ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
      w[i] = ((w[i - 16] ?? 0) + s0 + (w[i - 7] ?? 0) + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 =
        ((e >>> 6) | (e << 26)) ^
        ((e >>> 11) | (e << 21)) ^
        ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + (SHA256_K[i] ?? 0) + (w[i] ?? 0)) >>> 0;
      const S0 =
        ((a >>> 2) | (a << 30)) ^
        ((a >>> 13) | (a << 19)) ^
        ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const digest = new Uint8Array(SHA256_DIGEST_SIZE);
  const digestView = new DataView(digest.buffer);
  const words = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (let i = 0; i < words.length; i += 1) {
    digestView.setUint32(i * 4, words[i] ?? 0, false);
  }
  return digest;
}

export function sha256Hex(input: string): string {
  return bytesToHex(sha256Bytes(new TextEncoder().encode(input)));
}

export function hmacSha256Bytes(
  key: Uint8Array,
  message: Uint8Array,
): Uint8Array {
  const blockKey =
    key.length > SHA256_BLOCK_SIZE ? sha256Bytes(key) : key.slice(0);
  const paddedKey = new Uint8Array(SHA256_BLOCK_SIZE);
  paddedKey.set(blockKey);

  const inner = new Uint8Array(SHA256_BLOCK_SIZE + message.length);
  const outer = new Uint8Array(SHA256_BLOCK_SIZE + SHA256_DIGEST_SIZE);
  for (let i = 0; i < SHA256_BLOCK_SIZE; i += 1) {
    const byte = paddedKey[i] ?? 0;
    inner[i] = byte ^ HMAC_INNER_PAD;
    outer[i] = byte ^ HMAC_OUTER_PAD;
  }
  inner.set(message, SHA256_BLOCK_SIZE);
  outer.set(sha256Bytes(inner), SHA256_BLOCK_SIZE);
  return sha256Bytes(outer);
}

export function hmacSha256Hex(key: string, message: string): string {
  const encoder = new TextEncoder();
  return bytesToHex(
    hmacSha256Bytes(encoder.encode(key), encoder.encode(message)),
  );
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  const left = a.trim().toLowerCase();
  const right = b.trim().toLowerCase();
  let diff = left.length - right.length;
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i += 1) {
    diff |= (left.charCodeAt(i) | 0) ^ (right.charCodeAt(i) | 0);
  }
  return diff === 0;
}
