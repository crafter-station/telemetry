import {
  CRAFTER_HEADERS,
  type CrafterPlatform,
  type ParsedTraceparent,
  W3CTraceState,
  createTraceparent,
  parseTraceparent,
  redactRecord,
  redactString,
  redactUrl,
} from "./shared.js";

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

function sha256Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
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

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => v.toString(16).padStart(8, "0"))
    .join("");
}

export {
  CRAFTER_HEADERS,
  W3CTraceState,
  createTraceparent,
  parseTraceparent,
  redactRecord,
  redactUrl,
};
export type { CrafterPlatform, ParsedTraceparent };

export type TrafficSource =
  | "bot"
  | "agent"
  | "prefetch"
  | "monitor"
  | "browser"
  | "api";

export type LogLevel = "info" | "warn" | "error";

export type HeaderInput =
  | Pick<Headers, "get">
  | Record<string, string | null | undefined>;

export interface CanonicalErrorRecord {
  name: string;
  message: string;
  stack?: string;
}

export interface CanonicalLogRecord {
  timestamp: string;
  level: LogLevel;
  app: string;
  repo?: string;
  release?: string;
  platform?: CrafterPlatform;
  event: string;
  message?: string;
  traceId?: string;
  spanId?: string;
  route?: string;
  method?: string;
  statusCode?: number;
  durationMs?: number;
  trafficSource?: TrafficSource;
  fingerprint?: string;
  error?: CanonicalErrorRecord;
  attributes?: Record<string, unknown>;
}

export interface ShipEventOptions {
  ingestUrl?: string;
  ingestToken?: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export interface CrafterLoggerConfig {
  app: string;
  repo?: string;
  release?: string;
  platform?: CrafterPlatform;
  ingestUrl?: string;
  ingestToken?: string;
  ingestHeaders?: Record<string, string>;
  timeoutMs?: number;
  writeStdout?: (line: string) => void;
  writeStderr?: (line: string) => void;
  fetchImpl?: typeof fetch;
}

export type LogFields = Partial<
  Omit<CanonicalLogRecord, "timestamp" | "level" | "app" | "event" | "error">
> & {
  error?: unknown;
};

export interface CrafterLogger {
  info(event: string, fields?: LogFields): CanonicalLogRecord;
  warn(event: string, fields?: LogFields): CanonicalLogRecord;
  error(event: string, fields?: LogFields): CanonicalLogRecord;
  shipEvent(record: CanonicalLogRecord): Promise<boolean>;
}

const UUID_RX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DATE_RX = /^\d{4}-\d{2}-\d{2}$/;
const NUMERIC_RX = /^\d+$/;
const HEX_HASH_RX = /^[0-9a-f]{16,}$/i;

const AGENT_UA_RX =
  /\b(claude-user|claude-code|claudebot|anthropic-ai|openai-mcp|chatgpt-user|gptbot|oai-searchbot|codex|cursor|perplexitybot|perplexity-user|devin|windsurf|opencode|ai-sdk|mcp-inspector|hermes-agent|cohere-ai|bytespider|amazonbot|meta-externalagent)\b/i;
const MONITOR_UA_RX =
  /\b(uptimerobot|pingdom|healthcheck|statuscake|checkly|datadog|newrelic|better uptime|betterstack|kube-probe|prometheus|grafana|site24x7|synthetics|vercel-cron)\b/i;
const BOT_UA_RX =
  /\b(bot|crawler|spider|crawling|slurp|ahrefs|semrush|applebot|googlebot|bingbot|duckduckbot|baiduspider|yandexbot|petalbot|discordbot|slackbot|twitterbot|facebookexternalhit|linkedinbot|whatsapp|telegrambot|pinterest|embedly|scrapy)\b/i;
const BROWSER_ENGINE_RX =
  /\b(chrome|firefox|safari|edg|opera|opr|crios|fxios)\//i;

const INTERNAL_FRAME_RX =
  /(node_modules[\\/]|node:|bun:internal|\(internal\/|\[native code\]|<anonymous>)/i;

export function normalizeRoute(pathname: string): string {
  const trimmed = pathname.trim();
  if (!trimmed) return "/";

  let pathOnly = trimmed;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    try {
      pathOnly = new URL(trimmed).pathname;
    } catch {
      pathOnly = trimmed;
    }
  }

  const queryIndex = pathOnly.search(/[?#]/);
  if (queryIndex !== -1) {
    pathOnly = pathOnly.slice(0, queryIndex);
  }

  const segments = pathOnly.split("/").filter(Boolean);
  if (segments.length === 0) return "/";

  const normalized = segments.map((segment) => {
    if (UUID_RX.test(segment)) return ":uuid";
    if (DATE_RX.test(segment)) return ":date";
    if (NUMERIC_RX.test(segment)) return ":id";
    if (HEX_HASH_RX.test(segment)) return ":hash";
    return segment;
  });

  return `/${normalized.join("/")}`;
}

function readHeader(headers: HeaderInput, name: string): string {
  if (typeof (headers as Pick<Headers, "get">).get === "function") {
    return (headers as Pick<Headers, "get">).get(name) ?? "";
  }
  const bag = headers as Record<string, string | null | undefined>;
  const direct =
    bag[name] ?? bag[name.toLowerCase()] ?? bag[name.toUpperCase()];
  if (typeof direct === "string") return direct;
  const target = name.toLowerCase();
  for (const [key, value] of Object.entries(bag)) {
    if (key.toLowerCase() === target && typeof value === "string") {
      return value;
    }
  }
  return "";
}

function isTruthyHeader(value: string): boolean {
  const normalized = value.trim().toLowerCase();
  return normalized === "1" || normalized === "true" || normalized === "yes";
}

export function classifyTrafficSource(headers: HeaderInput): TrafficSource {
  const purpose = [
    readHeader(headers, "purpose"),
    readHeader(headers, "sec-purpose"),
    readHeader(headers, "x-purpose"),
  ]
    .join(" ")
    .toLowerCase();

  if (
    purpose.includes("prefetch") ||
    purpose.includes("prerender") ||
    isTruthyHeader(readHeader(headers, "next-router-prefetch")) ||
    isTruthyHeader(readHeader(headers, "x-middleware-prefetch"))
  ) {
    return "prefetch";
  }

  const userAgent = readHeader(headers, "user-agent");
  if (userAgent) {
    if (AGENT_UA_RX.test(userAgent)) return "agent";
    if (MONITOR_UA_RX.test(userAgent)) return "monitor";
    if (BOT_UA_RX.test(userAgent)) return "bot";
  }

  if (
    readHeader(headers, "sec-fetch-site") ||
    readHeader(headers, "sec-fetch-mode") ||
    readHeader(headers, "sec-ch-ua") ||
    (userAgent.toLowerCase().includes("mozilla") &&
      (readHeader(headers, "accept").toLowerCase().includes("text/html") ||
        BROWSER_ENGINE_RX.test(userAgent)))
  ) {
    return "browser";
  }

  return "api";
}

export function extractTopAppFrame(stack?: string): string {
  if (!stack || typeof stack !== "string") return "unknown";
  const lines = stack.split("\n");
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    const isV8Frame = line.startsWith("at ");
    const isJscFrame = !isV8Frame && line.includes("@");
    if (!isV8Frame && !isJscFrame) continue;
    if (INTERNAL_FRAME_RX.test(line)) continue;
    return isV8Frame ? line.slice(3).trim() : line;
  }
  return "unknown";
}

export function computeErrorFingerprint(input: {
  repo: string;
  route?: string;
  tool?: string;
  errorName: string;
  stack?: string;
}): string {
  const topFrame = extractTopAppFrame(input.stack);
  const route = input.route ? normalizeRoute(input.route) : "";
  const payload = [
    input.repo.trim(),
    route,
    input.tool?.trim() ?? "",
    input.errorName.trim(),
    topFrame,
  ].join("|");
  return sha256Hex(payload).slice(0, 16);
}

export function hashDailyIp(
  ip: string,
  salt: string,
  dateUtc?: string,
): string {
  const day = dateUtc ?? new Date().toISOString().slice(0, 10);
  const normalizedIp = ip.trim().toLowerCase();
  return sha256Hex(`${salt}:${day}:${normalizedIp}`);
}

function normalizeErrorField(error: unknown): CanonicalErrorRecord | undefined {
  if (error === undefined || error === null) return undefined;
  if (error instanceof Error) {
    return {
      name: error.name || "Error",
      message: redactString(error.message || ""),
      ...(error.stack ? { stack: redactString(error.stack) } : {}),
    };
  }
  if (typeof error === "object") {
    const rec = error as Record<string, unknown>;
    const name = typeof rec.name === "string" ? rec.name : "Error";
    const message =
      typeof rec.message === "string"
        ? redactString(rec.message)
        : String(error);
    const stack =
      typeof rec.stack === "string" ? redactString(rec.stack) : undefined;
    return {
      name,
      message,
      ...(stack ? { stack } : {}),
    };
  }
  return {
    name: "Error",
    message: redactString(String(error)),
  };
}

export async function shipEvent(
  record: CanonicalLogRecord,
  opts: ShipEventOptions = {},
): Promise<boolean> {
  const url = opts.ingestUrl?.trim();
  if (!url) return false;

  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") return false;

  try {
    const headers: Record<string, string> = {
      "content-type": "application/json",
      ...opts.headers,
    };
    const hasAuthHeader = Object.keys(headers).some(
      (k) => k.toLowerCase() === "authorization",
    );
    if (opts.ingestToken && !hasAuthHeader) {
      headers.authorization = `Bearer ${opts.ingestToken}`;
    }

    const sanitized = redactRecord(record);
    const timeoutMs = opts.timeoutMs ?? 2000;
    const response = await fetchImpl(url, {
      method: "POST",
      headers,
      body: JSON.stringify(sanitized),
      signal: AbortSignal.timeout(timeoutMs),
    });
    return response.ok;
  } catch {
    return false;
  }
}

export function createCrafterLogger(
  config: CrafterLoggerConfig,
): CrafterLogger {
  const writeStdout =
    config.writeStdout ??
    ((line: string) => {
      if (
        typeof process !== "undefined" &&
        typeof process.stdout?.write === "function"
      ) {
        process.stdout.write(`${line}\n`);
      } else {
        console.log(line);
      }
    });
  const writeStderr =
    config.writeStderr ??
    ((line: string) => {
      if (
        typeof process !== "undefined" &&
        typeof process.stderr?.write === "function"
      ) {
        process.stderr.write(`${line}\n`);
      } else {
        console.error(line);
      }
    });

  const shipOpts: ShipEventOptions = {
    ingestUrl: config.ingestUrl,
    ingestToken: config.ingestToken,
    headers: config.ingestHeaders,
    timeoutMs: config.timeoutMs,
    fetchImpl: config.fetchImpl,
  };

  const emit = (
    level: LogLevel,
    event: string,
    fields: LogFields = {},
  ): CanonicalLogRecord => {
    const { error, attributes, message, ...rest } = fields;
    const sanitizedAttributes =
      attributes !== undefined
        ? (redactRecord(attributes) as Record<string, unknown>)
        : undefined;

    const record: CanonicalLogRecord = {
      timestamp: new Date().toISOString(),
      level,
      app: config.app,
      ...(config.repo ? { repo: config.repo } : {}),
      ...(config.release ? { release: config.release } : {}),
      ...(config.platform ? { platform: config.platform } : {}),
      event,
      ...rest,
      ...(message !== undefined ? { message: redactString(message) } : {}),
      ...(error !== undefined ? { error: normalizeErrorField(error) } : {}),
      ...(sanitizedAttributes !== undefined
        ? { attributes: sanitizedAttributes }
        : {}),
    };

    try {
      const serialized = JSON.stringify(record);
      if (level === "error") {
        writeStderr(serialized);
      } else {
        writeStdout(serialized);
      }
    } catch {
      void 0;
    }

    if (config.ingestUrl) {
      void shipEvent(record, shipOpts);
    }

    return record;
  };

  return {
    info(event, fields) {
      return emit("info", event, fields);
    },
    warn(event, fields) {
      return emit("warn", event, fields);
    },
    error(event, fields) {
      return emit("error", event, fields);
    },
    shipEvent(record) {
      return shipEvent(record, shipOpts);
    },
  };
}
