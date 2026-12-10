import {
  CRAFTER_HEADERS,
  type CrafterPlatform,
  type ParsedTraceparent,
  W3CTraceState,
  createTraceparent,
  hmacSha256Hex,
  parseTraceparent,
  redactRecord,
  redactString,
  redactUrl,
  sha256Hex,
  timingSafeEqualHex,
} from "./shared.js";

export {
  CRAFTER_HEADERS,
  W3CTraceState,
  createTraceparent,
  hmacSha256Hex,
  parseTraceparent,
  redactRecord,
  redactUrl,
  sha256Hex,
  timingSafeEqualHex,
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
