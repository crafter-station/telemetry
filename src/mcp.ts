import { W3CTraceState, isPlainObject, parseTraceparent } from "./shared.js";

const GLOBAL_OTEL_API_KEY = Symbol.for("opentelemetry.js.api.1");
const DEFAULT_TRACER_NAME = "@crafter/telemetry/mcp";

export const META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion";
export const SPAN_KIND_SERVER = 1;
export const SPAN_STATUS_ERROR = 2;

export const VERCEL_RPC_ATTRIBUTES = {
  outcome: "vercel.rpc.outcome",
  clientName: "vercel.rpc.client.name",
  route: "vercel.rpc.route",
  authOutcome: "vercel.rpc.auth.outcome",
} as const;

export type OtelAttributes = Record<string, string | number | boolean>;

const SYNTHETIC_USER_AGENT_RX = /^crafter-rsi-probe\//i;
const SYNTHETIC_HEADER = "x-crafter-synthetic";
const SYNTHETIC_CLIENT_NAME = "synthetic";

export type SyntheticRequestInput =
  | Request
  | Headers
  | Pick<Headers, "get">
  | Record<string, string | string[] | undefined>;

function readRequestHeader(
  input: SyntheticRequestInput,
  name: string,
): string | undefined {
  if (input === null || typeof input !== "object") return undefined;

  const candidate = input as {
    get?: unknown;
    headers?: unknown;
  };
  if (typeof candidate.get === "function") {
    const value = (input as Pick<Headers, "get">).get(name);
    return typeof value === "string" ? value : undefined;
  }
  const nested = candidate.headers as Pick<Headers, "get"> | undefined;
  if (nested && typeof nested.get === "function") {
    const value = nested.get(name);
    return typeof value === "string" ? value : undefined;
  }

  const target = name.toLowerCase();
  for (const [key, value] of Object.entries(
    input as Record<string, string | string[] | undefined>,
  )) {
    if (key.toLowerCase() !== target) continue;
    if (typeof value === "string") return value;
    if (Array.isArray(value)) return value[0];
    return undefined;
  }
  return undefined;
}

export function isSyntheticRequest(input: SyntheticRequestInput): boolean {
  const userAgent = readRequestHeader(input, "user-agent");
  if (
    typeof userAgent === "string" &&
    SYNTHETIC_USER_AGENT_RX.test(userAgent.trim())
  ) {
    return true;
  }
  const flag = readRequestHeader(input, SYNTHETIC_HEADER);
  if (typeof flag !== "string") return false;
  const normalized = flag.trim().toLowerCase();
  return normalized !== "" && normalized !== "0" && normalized !== "false";
}

interface OtelSpan {
  setStatus(status: { code: number }): unknown;
  end(): void;
}

export interface OtelSpanContext {
  traceId: string;
  spanId: string;
  traceFlags: number;
  isRemote?: boolean;
  traceState?: unknown;
}

interface OtelTracer {
  startSpan(
    name: string,
    options: {
      kind: number;
      startTime: number;
      attributes: OtelAttributes;
      links?: Array<{ context: OtelSpanContext }>;
    },
    context?: unknown,
  ): OtelSpan;
}

interface GlobalOtelApi {
  trace?: { getTracer(name: string): OtelTracer };
  context?: { active(): unknown };
}

interface McpTracing {
  tracer: OtelTracer;
  activeContext(): unknown;
}

export type RpcOutcome =
  | "success"
  | "input_required"
  | "request_error"
  | "api_error"
  | "tool_error"
  | "execution_failure";

export type McpAuthOutcome = "authorized" | "anonymous";

export interface ClassifiedMcpFailure {
  outcome: Exclude<RpcOutcome, "success" | "input_required">;
  errorType: string;
}

export interface McpRequestLike {
  headers: Pick<Headers, "get">;
}

export interface McpTelemetryOptions {
  route?: string;
  tracerName?: string;
  authOutcome?: McpAuthOutcome;
  registeredTools?: ReadonlySet<string>;
  registeredPrompts?: ReadonlySet<string>;
  extraKnownMethods?: ReadonlySet<string>;
  syntheticPolicy?: "drop" | "tag";
  classifyToolError?: (
    result: Record<string, unknown>,
  ) => ClassifiedMcpFailure | undefined;
}

export interface McpMessageTelemetry {
  recordNotification(): void;
  recordResult(
    result: Record<string, unknown>,
    extraAttributes?: OtelAttributes,
  ): void;
  recordJsonRpcError(
    code: number,
    override?: ClassifiedMcpFailure,
    extraAttributes?: OtelAttributes,
  ): void;
  recordCancelled(): void;
}

const KNOWN_MCP_METHODS = new Set([
  "initialize",
  "server/discover",
  "ping",
  "tools/list",
  "tools/call",
  "resources/list",
  "resources/read",
  "resources/templates/list",
  "resources/directory/read",
  "resources/subscribe",
  "resources/unsubscribe",
  "prompts/list",
  "prompts/get",
  "skills/list",
  "skills/get",
  "completion/complete",
  "logging/setLevel",
  "notifications/initialized",
  "notifications/cancelled",
  "notifications/roots/list_changed",
  "notifications/progress",
  "notifications/tasks/status",
  "tasks/get",
  "tasks/result",
  "tasks/list",
  "tasks/cancel",
  "subscriptions/listen",
  "events/list",
  "events/subscribe",
  "events/unsubscribe",
]);

const SPECIFIC_CLIENT_RULES: ReadonlyArray<readonly [RegExp, string]> = [
  [/^crafter-rsi-probe\b/i, "rsi-probe"],
  [/claude-code/i, "claude-code"],
  [/codex/i, "codex"],
  [/Visual Studio Code|\bvscode\b|copilot/i, "vscode"],
  [/windsurf|codeium/i, "windsurf"],
  [/gemini/i, "gemini"],
  [/grok/i, "grok"],
  [/hermes-agent|nousresearch/i, "hermes"],
  [/opencode/i, "opencode"],
  [/perplexity/i, "perplexity"],
  [/mcp-inspector|modelcontextprotocol\/inspector/i, "mcp-inspector"],
];

const USER_AGENT_RULES: ReadonlyArray<readonly [RegExp, string]> = [
  [/^Claude-User\b|^claude\b/i, "claude"],
  [/^openai-mcp\b|^chatgpt\b/i, "chatgpt"],
  [/^Cursor\b/i, "cursor"],
  [/^Muse\b/i, "muse"],
  [/^v0\b/i, "v0"],
  [/^Devin\b/i, "devin"],
  [/^omp\b/i, "omp"],
];

const RUNTIME_RULES: ReadonlyArray<readonly [RegExp, string]> = [
  [/^ai-sdk\b/i, "ai-sdk"],
  [/^(node|undici|node-fetch|axios)\b/i, "node"],
  [/^(python-httpx2?|python-requests|python-urllib|aiohttp)\b/i, "python"],
  [/^Go-http-client\b/i, "go"],
  [/^Bun\b/i, "bun"],
  [/^Deno\b/i, "deno"],
  [/^zig\b/i, "zig"],
  [/^curl\b/i, "curl"],
  [/^(okhttp|Java)\b/i, "java"],
];

const REQUEST_RPC_ERRORS = new Map<number, string>([
  [-32700, "invalid_request"],
  [-32600, "invalid_request"],
  [-32601, "not_found"],
  [-32602, "invalid_request"],
  [-32002, "not_found"],
  [-32021, "invalid_request"],
  [-32022, "invalid_request"],
  [-32011, "not_found"],
  [-32012, "forbidden"],
  [-32013, "rate_limited"],
  [-32014, "invalid_request"],
  [-32015, "invalid_request"],
]);

const SERVER_FAILURES = new Set<RpcOutcome>([
  "execution_failure",
  "api_error",
  "tool_error",
]);

const DATED_PROTOCOL_RX = /^\d{4}-\d{2}-\d{2}$/;
const ERROR_TYPE_RX = /^[a-z][a-z0-9_.-]{0,63}$/;
const MAX_REQUEST_ID_LENGTH = 128;
const URL_ELICITATION_REQUIRED = -32042;

const NOOP_TELEMETRY: McpMessageTelemetry = {
  recordNotification() {},
  recordResult() {},
  recordJsonRpcError() {},
  recordCancelled() {},
};

function clientTraceFrom(meta: unknown): OtelSpanContext | undefined {
  if (!isPlainObject(meta)) return undefined;
  const parsed = parseTraceparent(meta.traceparent);
  if (!parsed) return undefined;
  const spanContext: OtelSpanContext = {
    traceId: parsed.traceId,
    spanId: parsed.spanId,
    traceFlags: parsed.traceFlags,
    isRemote: true,
  };
  const traceState = W3CTraceState.parse(meta.tracestate);
  if (traceState) {
    spanContext.traceState = traceState;
  }
  return spanContext;
}

function getMcpTracing(tracerName: string): McpTracing | undefined {
  const registry = globalThis as Record<symbol, GlobalOtelApi | undefined>;
  const api = registry[GLOBAL_OTEL_API_KEY];
  const provider = api?.trace;
  if (!provider) return undefined;
  const contextManager = api.context;
  return {
    tracer: provider.getTracer(tracerName),
    activeContext: () => contextManager?.active(),
  };
}

function firstMatch(
  rules: ReadonlyArray<readonly [RegExp, string]>,
  candidate: string | undefined,
): string | undefined {
  if (!candidate) return undefined;
  for (const [pattern, name] of rules) {
    if (pattern.test(candidate)) return name;
  }
  return undefined;
}

export function mcpClientName(
  userAgent: string | null | undefined,
  clientInfoName?: unknown,
): string {
  const agent =
    typeof userAgent === "string" ? userAgent.slice(0, 256) : undefined;
  const info =
    typeof clientInfoName === "string"
      ? clientInfoName.slice(0, 256)
      : undefined;

  return (
    firstMatch(SPECIFIC_CLIENT_RULES, agent) ??
    firstMatch(USER_AGENT_RULES, agent) ??
    firstMatch(SPECIFIC_CLIENT_RULES, info) ??
    firstMatch(USER_AGENT_RULES, info) ??
    firstMatch(RUNTIME_RULES, agent) ??
    "other"
  );
}

export function knownMcpMethod(
  method: unknown,
  extra?: ReadonlySet<string>,
): string {
  if (typeof method !== "string") return "other";
  if (KNOWN_MCP_METHODS.has(method) || extra?.has(method)) {
    return method;
  }
  return "other";
}

function datedProtocolVersion(value: unknown): string | undefined {
  return typeof value === "string" && DATED_PROTOCOL_RX.test(value)
    ? value
    : undefined;
}

function normalizeErrorType(raw: string, fallback: string): string {
  const lower = raw.toLowerCase();
  return ERROR_TYPE_RX.test(lower) ? lower : fallback;
}

function classifyRpcError(code: number): ClassifiedMcpFailure {
  const reqType = REQUEST_RPC_ERRORS.get(code);
  if (reqType) {
    return { outcome: "request_error", errorType: reqType };
  }
  return { outcome: "execution_failure", errorType: "internal_error" };
}

function registeredTarget(
  method: string,
  params: Record<string, unknown> | undefined,
  opts: McpTelemetryOptions,
): { attrKey: string; value: string } | undefined {
  const name = typeof params?.name === "string" ? params.name : undefined;
  if (!name) return undefined;
  if (method === "tools/call" && opts.registeredTools?.has(name)) {
    return { attrKey: "gen_ai.tool.name", value: name };
  }
  if (method === "prompts/get" && opts.registeredPrompts?.has(name)) {
    return { attrKey: "gen_ai.prompt.name", value: name };
  }
  return undefined;
}

export function startMcpMessageTelemetry(
  req: McpRequestLike,
  msg: Record<string, unknown>,
  opts: McpTelemetryOptions = {},
): McpMessageTelemetry {
  const synthetic = isSyntheticRequest(req.headers);
  if (synthetic && (opts.syntheticPolicy ?? "drop") === "drop") {
    return NOOP_TELEMETRY;
  }

  let tracing: McpTracing | undefined;
  try {
    tracing = getMcpTracing(opts.tracerName ?? DEFAULT_TRACER_NAME);
  } catch {
    return NOOP_TELEMETRY;
  }
  if (!tracing) return NOOP_TELEMETRY;

  const startTime = Date.now();
  let parentContext: unknown;
  try {
    parentContext = tracing.activeContext();
  } catch {
    parentContext = undefined;
  }

  const method = knownMcpMethod(msg.method, opts.extraKnownMethods);
  const params = isPlainObject(msg.params) ? msg.params : undefined;
  const meta = params && isPlainObject(params._meta) ? params._meta : undefined;
  const target = registeredTarget(method, params, opts);
  const clientInfoName =
    method === "initialize" && params && isPlainObject(params.clientInfo)
      ? params.clientInfo.name
      : undefined;
  const clientName = synthetic
    ? SYNTHETIC_CLIENT_NAME
    : mcpClientName(req.headers.get("user-agent"), clientInfoName);
  const requestProtocolVersion =
    datedProtocolVersion(meta?.[META_PROTOCOL_VERSION]) ??
    datedProtocolVersion(req.headers.get("mcp-protocol-version"));
  const clientTrace = clientTraceFrom(meta);
  const route = opts.route ?? "mcp";
  const authOutcome: McpAuthOutcome = opts.authOutcome ?? "anonymous";
  const rawId =
    Object.hasOwn(msg, "id") && msg.id !== undefined ? msg.id : undefined;
  const requestId =
    typeof rawId === "string" || typeof rawId === "number"
      ? String(rawId)
      : undefined;

  let finished = false;
  const emit = (input: {
    outcome: RpcOutcome;
    errorType?: string;
    rpcErrorCode?: number;
    negotiatedVersion?: string;
    extraAttributes?: OtelAttributes;
  }) => {
    if (finished || !tracing) return;
    finished = true;
    try {
      const attributes: OtelAttributes = {
        "mcp.method.name": method,
        [VERCEL_RPC_ATTRIBUTES.route]: route,
        [VERCEL_RPC_ATTRIBUTES.clientName]: clientName,
        [VERCEL_RPC_ATTRIBUTES.authOutcome]: authOutcome,
        [VERCEL_RPC_ATTRIBUTES.outcome]: input.outcome,
      };
      if (input.extraAttributes) {
        for (const [key, value] of Object.entries(input.extraAttributes)) {
          if (Object.hasOwn(attributes, key)) continue;
          if (
            typeof value === "string" ||
            typeof value === "number" ||
            typeof value === "boolean"
          ) {
            attributes[key] = value;
          }
        }
      }
      if (method === "tools/call") {
        attributes["gen_ai.operation.name"] = "execute_tool";
      }
      if (target) {
        attributes[target.attrKey] = target.value;
      }
      if (
        requestId !== undefined &&
        requestId.length <= MAX_REQUEST_ID_LENGTH
      ) {
        attributes["jsonrpc.request.id"] = requestId;
      }
      const version = input.negotiatedVersion ?? requestProtocolVersion;
      if (version) {
        attributes["mcp.protocol.version"] = version;
      }
      if (input.errorType) {
        attributes["error.type"] = normalizeErrorType(
          input.errorType,
          "internal_error",
        );
      }
      if (typeof input.rpcErrorCode === "number") {
        attributes["rpc.response.status_code"] = String(input.rpcErrorCode);
      }

      const spanName = target ? `${method} ${target.value}` : method;
      const links = clientTrace ? [{ context: clientTrace }] : undefined;
      const span = tracing.tracer.startSpan(
        spanName,
        {
          kind: SPAN_KIND_SERVER,
          startTime,
          attributes,
          ...(links ? { links } : {}),
        },
        parentContext,
      );
      if (SERVER_FAILURES.has(input.outcome)) {
        span.setStatus({ code: SPAN_STATUS_ERROR });
      }
      span.end();
    } catch {
      return;
    }
  };

  return {
    recordNotification() {
      emit({ outcome: "success" });
    },
    recordResult(result, extraAttributes) {
      const negotiatedVersion =
        method === "initialize"
          ? datedProtocolVersion(result.protocolVersion)
          : undefined;
      if (result.resultType === "input_required") {
        emit({ outcome: "input_required", negotiatedVersion, extraAttributes });
        return;
      }
      if (method === "tools/call" && result.isError === true) {
        const classified = opts.classifyToolError?.(result) ?? {
          outcome: "tool_error",
          errorType: "tool_error",
        };
        emit({
          outcome: classified.outcome,
          errorType: normalizeErrorType(classified.errorType, "tool_error"),
          negotiatedVersion,
          extraAttributes,
        });
        return;
      }
      emit({ outcome: "success", negotiatedVersion, extraAttributes });
    },
    recordJsonRpcError(code, override, extraAttributes) {
      if (code === URL_ELICITATION_REQUIRED) {
        emit({
          outcome: "input_required",
          rpcErrorCode: code,
          extraAttributes,
        });
        return;
      }
      const failure = override ?? classifyRpcError(code);
      emit({
        outcome: failure.outcome,
        errorType: failure.errorType,
        rpcErrorCode: code,
        extraAttributes,
      });
    },
    recordCancelled() {
      emit({ outcome: "request_error", errorType: "cancelled" });
    },
  };
}

export function recordMcpErrorSpan(
  req: McpRequestLike,
  rawOrParsedMsg: string | Record<string, unknown>,
  rpcErrorCode: number,
  failure: ClassifiedMcpFailure,
  opts: McpTelemetryOptions = {},
): void {
  try {
    const parsed: unknown =
      typeof rawOrParsedMsg === "string"
        ? JSON.parse(rawOrParsedMsg)
        : rawOrParsedMsg;
    if (
      !isPlainObject(parsed) ||
      parsed.jsonrpc !== "2.0" ||
      typeof parsed.method !== "string"
    ) {
      return;
    }
    const telemetry = startMcpMessageTelemetry(req, parsed, opts);
    telemetry.recordJsonRpcError(rpcErrorCode, failure);
  } catch {
    return;
  }
}
