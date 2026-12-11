import {
  hmacSha256Hex,
  isPlainObject,
  sha256Hex,
  timingSafeEqualHex,
} from "./shared.js";

export const FEEDBACK_SCHEMA = "crafter.feedback/v1";
export const FEEDBACK_TYPES = [
  "data_quality",
  "bug",
  "friction",
  "feature",
] as const;
export const FEEDBACK_IMPACTS = [
  "blocker",
  "wrong_data",
  "slow",
  "confusing",
  "minor",
] as const;
export const FEEDBACK_TASK_OUTCOMES = [
  "blocked",
  "worked_around",
  "friction",
] as const;

export type FeedbackType = (typeof FEEDBACK_TYPES)[number];
export type FeedbackImpact = (typeof FEEDBACK_IMPACTS)[number];
export type FeedbackTaskOutcome = (typeof FEEDBACK_TASK_OUTCOMES)[number];
export type FeedbackQueryContext = Record<string, string | number | boolean>;

export const MIN_NOTE_CHARS = 10;
export const MAX_NOTE_CHARS = 2000;
export const MAX_TASK_CHARS = 280;
export const MAX_TEXT_CHARS = 1000;
export const MAX_QUERY_CONTEXT_KEYS = 20;
export const MAX_REQUEST_ID_CHARS = 128;
export const DEFAULT_SIGNATURE_SKEW_SEC = 300;
export const DEFAULT_TIMEOUT_MS = 3000;

const TELEMETRY_USER_AGENT = "crafter-telemetry/0.2.1";
const DEFAULT_IMPACT: FeedbackImpact = "minor";

export interface FeedbackSubmissionV1 {
  schema: typeof FEEDBACK_SCHEMA;
  type: FeedbackType;
  note: string;
  impact: FeedbackImpact;
  taskOutcome?: FeedbackTaskOutcome;
  tool?: string;
  task?: string;
  expected?: string;
  actual?: string;
  queryContext?: FeedbackQueryContext;
  errorCode?: string;
  asOf?: string;
  model?: string;
  requestId?: string;
  userConfirmed?: boolean;
}

export type ParseFeedbackResult =
  | { ok: true; value: FeedbackSubmissionV1 }
  | { ok: false; error: string; field?: string };

export interface ParseFeedbackOptions {
  registeredTools?: ReadonlySet<string> | ReadonlyArray<string>;
  maxQueryContextKeys?: number;
}

const TOOL_NAME_RX = /^[A-Za-z][A-Za-z0-9._/:-]{0,63}$/;
const ERROR_CODE_RX = /^[A-Z_]{2,48}$/;
const MODEL_RX = /^[a-z0-9][a-z0-9._/-]{0,63}$/i;
const ISO_DATE_RX =
  /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;

const QUERY_KEY_RX = /^[A-Za-z_][A-Za-z0-9_.-]{0,39}$/;
const SAFE_QUERY_VALUE_RX = /^[\p{L}\p{N} .,:_/-]{1,80}$/u;
const RUC_RX = /^\d{11}$/;

const EMAIL_RX = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/;
const URL_RX = /https?:\/\/[^\s<>"'`]+/i;
const LOCAL_PATH_RX = /(?:[A-Za-z]:\\|\/(?:Users|home|root)\/)[^\s"'`]*/;
const TOKEN_RX =
  /\b(?:sk_live_|sk_test_|rk_live_|rk_test_|sk-|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|xox[bpar]-|re_|AIza)[A-Za-z0-9_-]{8,}\b/;
const BEARER_RX = /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/i;
const JWT_RX =
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/;
const PERU_PHONE_RX = /(?<![\d+])(?:\+?51[\s-]?)?9\d{8}(?![\d])/;
const INTL_PHONE_RX = /(?<![\d+])\+\d{7,15}(?![\d])/;
const DNI_RX = /(?<![\d])\d{8}(?![\d])/;

const EMAIL_GLOBAL_RX = new RegExp(EMAIL_RX.source, "g");
const URL_GLOBAL_RX = new RegExp(URL_RX.source, "gi");
const LOCAL_PATH_GLOBAL_RX = new RegExp(LOCAL_PATH_RX.source, "g");
const TOKEN_GLOBAL_RX = new RegExp(TOKEN_RX.source, "g");
const BEARER_GLOBAL_RX = new RegExp(BEARER_RX.source, "gi");
const JWT_GLOBAL_RX = new RegExp(JWT_RX.source, "g");
const PERU_PHONE_GLOBAL_RX = new RegExp(PERU_PHONE_RX.source, "g");
const INTL_PHONE_GLOBAL_RX = new RegExp(INTL_PHONE_RX.source, "g");
const DNI_GLOBAL_RX = new RegExp(DNI_RX.source, "g");

const URL_CREDENTIALS_RX = /^https?:\/\/[^/?#]*@/i;

export const DEFAULT_ALLOWED_URL_HOSTS: ReadonlyArray<string> = [
  "amigable.crafter.ing",
  "rsi.crafter.run",
  "crafterstation.com",
  "www.crafterstation.com",
];

export interface RedactFeedbackPiiOptions {
  allowedUrlHosts?: ReadonlyArray<string>;
}

function isFeedbackType(value: unknown): value is FeedbackType {
  return (
    typeof value === "string" &&
    (FEEDBACK_TYPES as ReadonlyArray<string>).includes(value)
  );
}

function isFeedbackImpact(value: unknown): value is FeedbackImpact {
  return (
    typeof value === "string" &&
    (FEEDBACK_IMPACTS as ReadonlyArray<string>).includes(value)
  );
}

function isFeedbackTaskOutcome(value: unknown): value is FeedbackTaskOutcome {
  return (
    typeof value === "string" &&
    (FEEDBACK_TASK_OUTCOMES as ReadonlyArray<string>).includes(value)
  );
}

function hostnameOf(raw: string): string | undefined {
  try {
    return new URL(raw).hostname.toLowerCase();
  } catch {
    return undefined;
  }
}

function urlIsAllowed(
  raw: string,
  allowedHosts: ReadonlyArray<string>,
): boolean {
  if (URL_CREDENTIALS_RX.test(raw)) return false;
  const host = hostnameOf(raw);
  return host !== undefined && allowedHosts.includes(host);
}

function containsPii(value: string, urlsArePii: boolean): boolean {
  if (EMAIL_RX.test(value)) return true;
  if (TOKEN_RX.test(value)) return true;
  if (BEARER_RX.test(value)) return true;
  if (JWT_RX.test(value)) return true;
  if (PERU_PHONE_RX.test(value)) return true;
  if (INTL_PHONE_RX.test(value)) return true;
  if (DNI_RX.test(value)) return true;
  if (LOCAL_PATH_RX.test(value)) return true;
  if (urlsArePii) {
    URL_RX.lastIndex = 0;
    if (URL_RX.test(value)) return true;
  }
  return false;
}

export function redactFeedbackPii(
  text: string,
  opts: RedactFeedbackPiiOptions = {},
): string {
  if (typeof text !== "string" || text.length === 0) return "";
  const allowedHosts = opts.allowedUrlHosts ?? DEFAULT_ALLOWED_URL_HOSTS;

  return text
    .replace(URL_GLOBAL_RX, (match) =>
      urlIsAllowed(match, allowedHosts) ? match : "<url>",
    )
    .replace(LOCAL_PATH_GLOBAL_RX, "<path>")
    .replace(EMAIL_GLOBAL_RX, "<email>")
    .replace(BEARER_GLOBAL_RX, "<token>")
    .replace(JWT_GLOBAL_RX, "<token>")
    .replace(TOKEN_GLOBAL_RX, "<token>")
    .replace(PERU_PHONE_GLOBAL_RX, "<phone>")
    .replace(INTL_PHONE_GLOBAL_RX, "<phone>")
    .replace(DNI_GLOBAL_RX, "<dni>");
}

export interface SanitizeQueryContextOptions {
  maxKeys?: number;
}

export function sanitizeQueryContext(
  input: unknown,
  opts: SanitizeQueryContextOptions = {},
): FeedbackQueryContext | undefined {
  if (!isPlainObject(input)) return undefined;
  const maxKeys = Math.max(
    0,
    Math.trunc(opts.maxKeys ?? MAX_QUERY_CONTEXT_KEYS),
  );
  const out: FeedbackQueryContext = {};
  let kept = 0;

  for (const [rawKey, rawValue] of Object.entries(input)) {
    if (kept >= maxKeys) break;
    const key = rawKey.trim();
    if (!QUERY_KEY_RX.test(key)) continue;

    if (typeof rawValue === "number") {
      if (!Number.isFinite(rawValue)) continue;
      out[key] = rawValue;
      kept += 1;
      continue;
    }
    if (typeof rawValue === "boolean") {
      out[key] = rawValue;
      kept += 1;
      continue;
    }
    if (typeof rawValue !== "string") continue;

    const value = rawValue.trim();
    if (!value) continue;
    const lowerKey = key.toLowerCase();
    if (lowerKey === "cursor") {
      out[key] = `<cursor:${rawValue.length}>`;
      kept += 1;
      continue;
    }
    if (lowerKey === "entity" && RUC_RX.test(value)) {
      out[key] = value;
      kept += 1;
      continue;
    }
    if (!SAFE_QUERY_VALUE_RX.test(value) || containsPii(value, true)) {
      out[key] = `<redacted:${rawValue.length}>`;
      kept += 1;
      continue;
    }
    out[key] = value;
    kept += 1;
  }

  return out;
}

function hasRegisteredTool(
  registry: ReadonlySet<string> | ReadonlyArray<string> | undefined,
  name: string,
): boolean {
  if (!registry) return true;
  if (Array.isArray(registry)) return registry.includes(name);
  return (registry as ReadonlySet<string>).has(name);
}

function readBoundedText(
  raw: unknown,
  field: string,
  maxLength: number,
): { ok: true; value?: string } | { ok: false; error: string } {
  if (raw === undefined || raw === null) return { ok: true };
  if (typeof raw !== "string")
    return { ok: false, error: `${field} must be a string` };
  const trimmed = raw.trim();
  if (!trimmed) return { ok: true };
  if (trimmed.length > maxLength) {
    return { ok: false, error: `${field} must be <= ${maxLength} characters` };
  }
  return { ok: true, value: trimmed };
}

export function parseFeedbackSubmission(
  input: unknown,
  opts: ParseFeedbackOptions = {},
): ParseFeedbackResult {
  if (!isPlainObject(input)) {
    return { ok: false, error: "feedback must be an object" };
  }
  if (input.schema !== FEEDBACK_SCHEMA) {
    return {
      ok: false,
      error: `schema must be "${FEEDBACK_SCHEMA}"`,
      field: "schema",
    };
  }
  if (!isFeedbackType(input.type)) {
    return {
      ok: false,
      error: `type must be one of ${FEEDBACK_TYPES.join(", ")}`,
      field: "type",
    };
  }
  if (typeof input.note !== "string") {
    return { ok: false, error: "note must be a string", field: "note" };
  }
  const note = input.note.trim();
  if (note.length < MIN_NOTE_CHARS || note.length > MAX_NOTE_CHARS) {
    return {
      ok: false,
      error: `note must be ${MIN_NOTE_CHARS}..${MAX_NOTE_CHARS} characters`,
      field: "note",
    };
  }

  const impact =
    input.impact === undefined || input.impact === null
      ? DEFAULT_IMPACT
      : input.impact;
  if (!isFeedbackImpact(impact)) {
    return {
      ok: false,
      error: `impact must be one of ${FEEDBACK_IMPACTS.join(", ")}`,
      field: "impact",
    };
  }

  const value: FeedbackSubmissionV1 = {
    schema: FEEDBACK_SCHEMA,
    type: input.type,
    note,
    impact,
  };

  if (input.taskOutcome !== undefined && input.taskOutcome !== null) {
    if (!isFeedbackTaskOutcome(input.taskOutcome)) {
      return {
        ok: false,
        error: `taskOutcome must be one of ${FEEDBACK_TASK_OUTCOMES.join(", ")}`,
        field: "taskOutcome",
      };
    }
    value.taskOutcome = input.taskOutcome;
  }

  if (input.tool !== undefined && input.tool !== null) {
    if (typeof input.tool !== "string") {
      return { ok: false, error: "tool must be a string", field: "tool" };
    }
    const tool = input.tool.trim();
    if (!TOOL_NAME_RX.test(tool)) {
      return {
        ok: false,
        error: "tool must be a valid tool name",
        field: "tool",
      };
    }
    if (!hasRegisteredTool(opts.registeredTools, tool)) {
      return { ok: false, error: `unknown tool: ${tool}`, field: "tool" };
    }
    value.tool = tool;
  }

  for (const [field, maxLength] of [
    ["task", MAX_TASK_CHARS],
    ["expected", MAX_TEXT_CHARS],
    ["actual", MAX_TEXT_CHARS],
  ] as const) {
    const read = readBoundedText(input[field], field, maxLength);
    if (!read.ok) return { ok: false, error: read.error, field };
    if (read.value !== undefined) value[field] = read.value;
  }

  const queryContext = sanitizeQueryContext(input.queryContext, {
    maxKeys: opts.maxQueryContextKeys,
  });
  if (queryContext && Object.keys(queryContext).length > 0) {
    value.queryContext = queryContext;
  }

  if (input.errorCode !== undefined && input.errorCode !== null) {
    if (typeof input.errorCode !== "string") {
      return {
        ok: false,
        error: "errorCode must be a string",
        field: "errorCode",
      };
    }
    const errorCode = input.errorCode.trim();
    if (!ERROR_CODE_RX.test(errorCode)) {
      return {
        ok: false,
        error: "errorCode must match /^[A-Z_]{2,48}$/",
        field: "errorCode",
      };
    }
    value.errorCode = errorCode;
  }

  if (input.asOf !== undefined && input.asOf !== null) {
    if (typeof input.asOf !== "string") {
      return { ok: false, error: "asOf must be a string", field: "asOf" };
    }
    const asOf = input.asOf.trim();
    if (!ISO_DATE_RX.test(asOf) || Number.isNaN(Date.parse(asOf))) {
      return {
        ok: false,
        error: "asOf must be an ISO date or timestamp",
        field: "asOf",
      };
    }
    value.asOf = asOf;
  }

  if (input.model !== undefined && input.model !== null) {
    if (typeof input.model !== "string") {
      return { ok: false, error: "model must be a string", field: "model" };
    }
    const model = input.model.trim();
    if (!MODEL_RX.test(model)) {
      return {
        ok: false,
        error: "model must match /^[a-z0-9][a-z0-9._\\/-]{0,63}$/i",
        field: "model",
      };
    }
    value.model = model;
  }

  if (input.requestId !== undefined && input.requestId !== null) {
    if (typeof input.requestId !== "string") {
      return {
        ok: false,
        error: "requestId must be a string",
        field: "requestId",
      };
    }
    const requestId = input.requestId.trim();
    if (requestId.length === 0 || requestId.length > MAX_REQUEST_ID_CHARS) {
      return {
        ok: false,
        error: `requestId must be <= ${MAX_REQUEST_ID_CHARS} characters`,
        field: "requestId",
      };
    }
    value.requestId = requestId;
  }

  if (input.userConfirmed !== undefined && input.userConfirmed !== null) {
    if (typeof input.userConfirmed !== "boolean") {
      return {
        ok: false,
        error: "userConfirmed must be a boolean",
        field: "userConfirmed",
      };
    }
    value.userConfirmed = input.userConfirmed;
  }

  return { ok: true, value };
}

export interface FeedbackDedupeInput {
  type: FeedbackType;
  note: string;
  app?: string;
  tool?: string;
  errorCode?: string;
  requestId?: string;
  queryContext?: FeedbackQueryContext;
  taskOutcome?: FeedbackTaskOutcome;
}

function normalizeNote(note: string): string {
  return note.trim().toLowerCase().replace(/\s+/g, " ");
}

function serializeQueryContext(
  context: FeedbackQueryContext | undefined,
): string {
  if (!context) return "";
  return Object.keys(context)
    .sort()
    .map((key) => `${key}=${String(context[key])}`)
    .join(",");
}

export function computeFeedbackDedupeKey(input: FeedbackDedupeInput): string {
  const parts = [
    (input.app ?? "").trim().toLowerCase(),
    input.type,
    (input.tool ?? "").trim().toLowerCase(),
    normalizeNote(input.note),
    (input.errorCode ?? "").trim().toUpperCase(),
    (input.requestId ?? "").trim(),
    serializeQueryContext(input.queryContext),
  ];
  const taskOutcome = (input.taskOutcome ?? "").trim().toLowerCase();
  if (taskOutcome) parts.push(`outcome=${taskOutcome}`);
  return sha256Hex(parts.join("|")).slice(0, 16);
}

export function signFeedbackPayload(
  key: string,
  timestampSec: number,
  rawBody: string,
): string {
  const timestamp = Math.trunc(timestampSec);
  return `sha256=${hmacSha256Hex(key, `${timestamp}.${rawBody}`)}`;
}

export interface VerifyFeedbackSignatureInput {
  key: string;
  timestampHeader: string | number | null | undefined;
  signatureHeader: string | null | undefined;
  rawBody: string;
  maxSkewSec?: number;
  nowSec?: number;
}

function parseTimestampHeader(
  raw: string | number | null | undefined,
): number | undefined {
  if (typeof raw === "number") {
    return Number.isFinite(raw) ? Math.trunc(raw) : undefined;
  }
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!/^\d{1,12}$/.test(trimmed)) return undefined;
  const parsed = Number.parseInt(trimmed, 10);
  return Number.isFinite(parsed) ? parsed : undefined;
}

export function verifyFeedbackSignature(
  input: VerifyFeedbackSignatureInput,
): boolean {
  if (typeof input.key !== "string" || input.key.length === 0) return false;
  const timestamp = parseTimestampHeader(input.timestampHeader);
  if (timestamp === undefined) return false;

  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const skew = Math.abs(nowSec - timestamp);
  if (skew > (input.maxSkewSec ?? DEFAULT_SIGNATURE_SKEW_SEC)) return false;

  if (typeof input.signatureHeader !== "string") return false;
  const provided = input.signatureHeader.trim().toLowerCase();
  if (!provided.startsWith("sha256=")) return false;
  const providedHex = provided.slice("sha256=".length);
  if (!/^[0-9a-f]{64}$/.test(providedHex)) return false;

  const expected = hmacSha256Hex(input.key, `${timestamp}.${input.rawBody}`);
  return timingSafeEqualHex(expected, providedHex);
}

export function redactFeedbackItem(
  item: FeedbackSubmissionV1,
  opts: RedactFeedbackPiiOptions = {},
): FeedbackSubmissionV1 {
  const sanitized: FeedbackSubmissionV1 = {
    ...item,
    note: redactFeedbackPii(item.note, opts),
  };
  if (item.task !== undefined) {
    sanitized.task = redactFeedbackPii(item.task, opts);
  }
  if (item.expected !== undefined) {
    sanitized.expected = redactFeedbackPii(item.expected, opts);
  }
  if (item.actual !== undefined) {
    sanitized.actual = redactFeedbackPii(item.actual, opts);
  }
  return sanitized;
}

function readEnv(): Record<string, string | undefined> {
  if (
    typeof process !== "undefined" &&
    typeof process.env === "object" &&
    process.env !== null
  ) {
    return process.env as Record<string, string | undefined>;
  }
  return {};
}

function isOptOut(value: string | undefined): boolean {
  if (value === undefined) return false;
  const normalized = value.trim().toLowerCase();
  return normalized === "0" || normalized === "false" || normalized === "off";
}

function isTruthyFlag(value: string | undefined): boolean {
  if (value === undefined) return false;
  const normalized = value.trim().toLowerCase();
  return (
    normalized === "1" ||
    normalized === "true" ||
    normalized === "yes" ||
    normalized === "on"
  );
}

export function isFeedbackEnabled(
  env: Record<string, string | undefined> = readEnv(),
): boolean {
  if (isOptOut(env.AMIGABLE_FEEDBACK)) return false;
  if (isOptOut(env.CRAFTER_FEEDBACK)) return false;
  if (isTruthyFlag(env.DO_NOT_TRACK)) return false;
  return true;
}

export interface SubmitFeedbackHttpOptions {
  endpoint: string;
  payload: unknown;
  timeoutMs?: number;
  headers?: Record<string, string>;
  fetchImpl?: typeof fetch;
  env?: Record<string, string | undefined>;
}

export async function submitFeedbackHttp(
  options: SubmitFeedbackHttpOptions,
): Promise<boolean> {
  const endpoint = options.endpoint?.trim();
  if (!endpoint) return false;
  if (!isFeedbackEnabled(options.env ?? readEnv())) return false;

  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") return false;

  const parsed = parseFeedbackSubmission(options.payload);
  if (!parsed.ok) return false;

  try {
    const response = await fetchImpl(endpoint, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...options.headers,
      },
      body: JSON.stringify(redactFeedbackItem(parsed.value)),
      signal: AbortSignal.timeout(options.timeoutMs ?? DEFAULT_TIMEOUT_MS),
    });
    return response.ok;
  } catch {
    return false;
  }
}

export interface FeedbackRelayOptions {
  rsiUrl: string;
  signingKey: string;
  app: string;
  repo?: string;
  registeredTools?: ReadonlySet<string> | ReadonlyArray<string>;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

export interface FeedbackRelayRequest {
  payload: unknown;
  ip?: string;
  requestId?: string;
}

export type FeedbackRelayResult =
  | { ok: true; status: number; id: string; dedupeKey: string }
  | { ok: false; status: number; error: string; dedupeKey?: string };

export function createFeedbackRelay(
  options: FeedbackRelayOptions,
): (request: FeedbackRelayRequest) => Promise<FeedbackRelayResult> {
  const now = options.now ?? Date.now;

  return async (
    request: FeedbackRelayRequest,
  ): Promise<FeedbackRelayResult> => {
    const parsed = parseFeedbackSubmission(request.payload, {
      registeredTools: options.registeredTools,
    });
    if (!parsed.ok) {
      return { ok: false, status: 400, error: parsed.error };
    }

    const item = redactFeedbackItem(parsed.value);
    const nowMs = now();
    const timestampSec = Math.floor(nowMs / 1000);
    const utcDate = new Date(nowMs).toISOString().slice(0, 10);
    const dedupeKey = computeFeedbackDedupeKey({
      app: options.app,
      type: item.type,
      note: item.note,
      tool: item.tool,
      errorCode: item.errorCode,
      requestId: request.requestId ?? item.requestId,
      queryContext: item.queryContext,
      taskOutcome: item.taskOutcome,
    });

    const envelope = {
      schema: FEEDBACK_SCHEMA,
      app: options.app,
      ...(options.repo ? { repo: options.repo } : {}),
      receivedAt: new Date(nowMs).toISOString(),
      ipHash: request.ip
        ? hmacSha256Hex(options.signingKey, `${request.ip.trim()}${utcDate}`)
        : undefined,
      dedupeKey,
      item,
    };
    const rawBody = JSON.stringify(envelope);
    const signature = signFeedbackPayload(
      options.signingKey,
      timestampSec,
      rawBody,
    );

    const fetchImpl = options.fetchImpl ?? globalThis.fetch;
    if (typeof fetchImpl !== "function") {
      return {
        ok: false,
        status: 0,
        error: "fetch is unavailable",
        dedupeKey,
      };
    }

    try {
      const response = await fetchImpl(options.rsiUrl, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-rsi-app": options.app,
          "x-rsi-timestamp": String(timestampSec),
          "x-rsi-signature": signature,
          "user-agent": TELEMETRY_USER_AGENT,
        },
        body: rawBody,
        signal: AbortSignal.timeout(options.timeoutMs ?? DEFAULT_TIMEOUT_MS),
      });
      if (!response.ok) {
        return {
          ok: false,
          status: response.status,
          error: `relay responded ${response.status}`,
          dedupeKey,
        };
      }
      return {
        ok: true,
        status: response.status,
        id: `fb_${dedupeKey}`,
        dedupeKey,
      };
    } catch {
      return {
        ok: false,
        status: 0,
        error: "relay request failed",
        dedupeKey,
      };
    }
  };
}
