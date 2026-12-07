import { afterEach, describe, expect, test } from "bun:test";
import { OTLPHttpJsonTraceExporter } from "@vercel/otel";
import { crafterAiTelemetry } from "../src/ai.js";
import { createAstroTelemetryMiddleware } from "../src/astro.js";
import { createTelemetryClient } from "../src/client.js";
import {
  CRAFTER_HEADERS,
  W3CTraceState,
  classifyTrafficSource,
  computeErrorFingerprint,
  createCrafterLogger,
  createTraceparent,
  extractTopAppFrame,
  hashDailyIp,
  normalizeRoute,
  parseTraceparent,
  redactRecord,
  redactUrl,
  shipEvent,
} from "../src/core.js";
import * as rootBarrel from "../src/index.js";
import {
  META_PROTOCOL_VERSION,
  SPAN_KIND_SERVER,
  SPAN_STATUS_ERROR,
  VERCEL_RPC_ATTRIBUTES,
  knownMcpMethod,
  mcpClientName,
  recordMcpErrorSpan,
  startMcpMessageTelemetry,
} from "../src/mcp.js";
import {
  RedactRequestHeadersSpanProcessor,
  buildCrafterOtelConfig,
  createOnRequestError,
  registerCrafterTelemetry,
} from "../src/next.js";

const GLOBAL_OTEL_API_KEY = Symbol.for("opentelemetry.js.api.1");

interface RecordedSpan {
  name: string;
  kind: number;
  startTime: number;
  attributes: Record<string, string | number | boolean>;
  links?: Array<{ context: Record<string, unknown> }>;
  parentContext: unknown;
  status?: { code: number };
  ended: boolean;
}

function installMockOtel(activeContextValue: unknown = { mockParent: true }) {
  const spans: RecordedSpan[] = [];
  const registry = globalThis as Record<symbol, unknown>;
  const prev = registry[GLOBAL_OTEL_API_KEY];

  registry[GLOBAL_OTEL_API_KEY] = {
    trace: {
      getTracer(_name: string) {
        return {
          startSpan(
            name: string,
            options: {
              kind: number;
              startTime: number;
              attributes: Record<string, string | number | boolean>;
              links?: Array<{ context: Record<string, unknown> }>;
            },
            parentContext?: unknown,
          ) {
            const rec: RecordedSpan = {
              name,
              kind: options.kind,
              startTime: options.startTime,
              attributes: { ...options.attributes },
              links: options.links,
              parentContext,
              ended: false,
            };
            spans.push(rec);
            return {
              setStatus(status: { code: number }) {
                rec.status = status;
              },
              end() {
                rec.ended = true;
              },
            };
          },
        };
      },
    },
    context: {
      active() {
        return activeContextValue;
      },
    },
  };

  return {
    spans,
    restore() {
      if (prev === undefined) {
        delete registry[GLOBAL_OTEL_API_KEY];
      } else {
        registry[GLOBAL_OTEL_API_KEY] = prev;
      }
    },
  };
}

let cleanup: (() => void) | undefined;

afterEach(() => {
  cleanup?.();
  cleanup = undefined;
  Reflect.deleteProperty(process.env, "CRAFTER_OTLP_TRACES_URL");
  Reflect.deleteProperty(process.env, "OTLP_TRACES_URL");
  Reflect.deleteProperty(process.env, "CRAFTER_TELEMETRY");
});

describe("core primitives", () => {
  test("exports canonical CRAFTER_HEADERS", () => {
    expect(CRAFTER_HEADERS).toEqual({
      traceparent: "traceparent",
      tracestate: "tracestate",
      app: "x-crafter-app",
      release: "x-crafter-release",
      platform: "x-crafter-platform",
    });
  });

  test("normalizes UUIDs, hex hashes, numeric IDs, dates, slashes, and query strings", () => {
    expect(normalizeRoute("")).toBe("/");
    expect(normalizeRoute("///")).toBe("/");
    expect(
      normalizeRoute(
        "//users//550e8400-e29b-41d4-a716-446655440000/posts/12345/?tab=top#section",
      ),
    ).toBe("/users/:uuid/posts/:id");
    expect(
      normalizeRoute(
        "/commits/9f86d081884c7d659a2feaa0c55ad015/day/2026-12-07",
      ),
    ).toBe("/commits/:hash/day/:date");
    expect(normalizeRoute("/cafe/deadbeef/settings")).toBe(
      "/cafe/deadbeef/settings",
    );
    expect(
      normalizeRoute("https://crafterstation.com/api/items/42?secret=1"),
    ).toBe("/api/items/:id");
  });

  test("classifies traffic sources across prefetch, agent, monitor, bot, browser, and api", () => {
    expect(
      classifyTrafficSource(new Headers({ "sec-purpose": "prefetch" })),
    ).toBe("prefetch");
    expect(classifyTrafficSource({ "next-router-prefetch": "1" })).toBe(
      "prefetch",
    );
    expect(classifyTrafficSource({ "User-Agent": "Claude-User/1.0" })).toBe(
      "agent",
    );
    expect(classifyTrafficSource({ "user-agent": "openai-mcp/2.0" })).toBe(
      "agent",
    );
    expect(classifyTrafficSource({ "user-agent": "GPTBot/1.0" })).toBe("agent");
    expect(classifyTrafficSource({ "user-agent": "UptimeRobot/2.0" })).toBe(
      "monitor",
    );
    expect(
      classifyTrafficSource({
        "user-agent": "Googlebot/2.1 (+http://www.google.com/bot.html)",
      }),
    ).toBe("bot");
    expect(
      classifyTrafficSource({ "user-agent": "Slackbot-LinkExpanding" }),
    ).toBe("bot");
    expect(
      classifyTrafficSource({
        "user-agent": "Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36",
        "sec-fetch-site": "same-origin",
      }),
    ).toBe("browser");
    expect(classifyTrafficSource({ "user-agent": "curl/8.7.1" })).toBe("api");
    expect(classifyTrafficSource({})).toBe("api");
  });

  test("recursively redacts sensitive keys, bearer tokens, JWTs, and circular refs", () => {
    const input: Record<string, unknown> = {
      authorization: "Bearer supersecretvalue12345",
      cookie: "sid=abc",
      nested: {
        apiKey: "key-123",
        xApiKey: "abc",
        "x-api-key": "xyz",
        password: "hunter2",
        secret: "s3cr3t",
        token: "tok",
        note: "Header was Bearer eyJhbGciOiJIUzI1NiJ9.payload123456.sig123456789",
        ok: "visible",
      },
      list: [{ token: "abc" }, "Basic dXNlcjpwYXNzMTIzNDU="],
    };
    input.self = input;

    const result = redactRecord(input) as Record<string, unknown>;
    expect(result.authorization).toBe("[REDACTED]");
    expect(result.cookie).toBe("[REDACTED]");
    expect(result.self).toBe("[Circular]");

    const nested = result.nested as Record<string, unknown>;
    expect(nested.apiKey).toBe("[REDACTED]");
    expect(nested["x-api-key"]).toBe("[REDACTED]");
    expect(nested.password).toBe("[REDACTED]");
    expect(nested.secret).toBe("[REDACTED]");
    expect(nested.token).toBe("[REDACTED]");
    expect(nested.note).toBe("Header was Bearer [REDACTED]");
    expect(nested.ok).toBe("visible");

    const list = result.list as unknown[];
    expect(list[0]).toEqual({ token: "[REDACTED]" });
    expect(list[1]).toBe("Basic [REDACTED]");
    expect(input.authorization).toBe("Bearer supersecretvalue12345");
  });

  test("redacts URL credentials, sensitive query params, and OAuth hashes", () => {
    const abs = redactUrl(
      "https://admin:hunter2@api.crafter.ing/v1/auth?token=abc123&page=2&api_key=xyz#access_token=tok999",
    );
    expect(abs).not.toContain("hunter2");
    expect(abs).not.toContain("abc123");
    expect(abs).not.toContain("xyz");
    expect(abs).not.toContain("tok999");
    expect(abs).toContain("page=2");
    expect(abs).toContain("token=REDACTED");
    expect(abs).toContain("api_key=REDACTED");

    const rel = redactUrl("/api/callback?secret=topsecret&ok=true");
    expect(rel).toBe("/api/callback?secret=REDACTED&ok=true");
  });

  test("extracts top application frame skipping node_modules and node internals", () => {
    const stack = [
      "TypeError: Cannot read properties of undefined",
      "    at processTicksAndRejections (node:internal/process/task_queues:95:5)",
      "    at runHandler (/app/node_modules/next/dist/server/route.js:12:3)",
      "    at handleCheckout (/app/src/routes/checkout.ts:88:14)",
      "    at dispatch (/app/src/server.ts:20:5)",
    ].join("\n");

    expect(extractTopAppFrame(stack)).toBe(
      "handleCheckout (/app/src/routes/checkout.ts:88:14)",
    );
    expect(extractTopAppFrame(undefined)).toBe("unknown");
    expect(
      extractTopAppFrame(
        "Error: x\n    at internal (node:internal/timers:1:1)\n    at dep (/app/node_modules/pkg/index.js:1:1)",
      ),
    ).toBe("unknown");
  });

  test("computes deterministic 16-hex SHA-256 error fingerprint", () => {
    const stack = "Error: fail\n    at getOrder (/app/src/orders.ts:44:9)";
    const fp1 = computeErrorFingerprint({
      repo: "crafter-station/store",
      route: "/orders/123",
      errorName: "OrderError",
      stack,
    });
    const fp2 = computeErrorFingerprint({
      repo: "crafter-station/store",
      route: "/orders/999",
      errorName: "OrderError",
      stack,
    });
    const fp3 = computeErrorFingerprint({
      repo: "crafter-station/store",
      route: "/orders/999",
      tool: "lookup_order",
      errorName: "OrderError",
      stack,
    });

    expect(fp1).toMatch(/^[0-9a-f]{16}$/);
    expect(fp1).toBe(fp2);
    expect(fp1).not.toBe(fp3);
  });

  test("parses and generates W3C traceparent and tracestate", () => {
    const tp = createTraceparent(true);
    const parsed = parseTraceparent(tp);
    expect(parsed).toBeDefined();
    expect(parsed?.version).toBe("00");
    expect(parsed?.sampled).toBe(true);
    expect(parsed?.traceFlags).toBe(1);

    const unsampled = parseTraceparent(createTraceparent(false));
    expect(unsampled?.sampled).toBe(false);
    expect(unsampled?.traceFlags).toBe(0);

    expect(
      parseTraceparent(
        "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
      ),
    ).toBeUndefined();
    expect(
      parseTraceparent(
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
      ),
    ).toBeUndefined();
    expect(
      parseTraceparent(
        "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
      ),
    ).toBeUndefined();

    const ts = W3CTraceState.parse("congo=t61rcWkgMzE, rojo=00f067aa0ba902b7");
    expect(ts?.get("congo")).toBe("t61rcWkgMzE");
    expect(ts?.set("crafter", "v1").serialize()).toBe(
      "crafter=v1,congo=t61rcWkgMzE,rojo=00f067aa0ba902b7",
    );
    expect(ts?.unset("congo").serialize()).toBe("rojo=00f067aa0ba902b7");
  });

  test("hashes daily IP deterministically and rotates across UTC days", () => {
    const day1a = hashDailyIp("203.0.113.42", "salt-a", "2026-12-07");
    const day1b = hashDailyIp(" 203.0.113.42 ", "salt-a", "2026-12-07");
    const day2 = hashDailyIp("203.0.113.42", "salt-a", "2026-12-08");
    const otherSalt = hashDailyIp("203.0.113.42", "salt-b", "2026-12-07");

    expect(day1a).toMatch(/^[0-9a-f]{64}$/);
    expect(day1a).toBe(day1b);
    expect(day1a).not.toBe(day2);
    expect(day1a).not.toBe(otherSalt);
  });

  test("logs canonical JSON and ships sanitized events fail-open", async () => {
    const stdoutLines: string[] = [];
    const stderrLines: string[] = [];
    const shipped: Array<{ url: string; init: RequestInit }> = [];

    const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      shipped.push({ url: String(input), init: init ?? {} });
      return new Response(null, { status: 202 });
    }) as typeof fetch;

    const logger = createCrafterLogger({
      app: "petdex",
      repo: "crafter-station/petdex",
      release: "1.2.3",
      platform: "api",
      ingestUrl: "https://ingest.crafter.ing/events",
      ingestToken: "secret-ingest-tok",
      writeStdout: (line) => stdoutLines.push(line),
      writeStderr: (line) => stderrLines.push(line),
      fetchImpl: mockFetch,
    });

    const infoRec = logger.info("pet.viewed", {
      route: "/pets/42",
      attributes: { authorization: "Bearer abcdefgh1234", slug: "mochi" },
    });
    expect(stdoutLines).toHaveLength(1);
    const parsedInfo = JSON.parse(stdoutLines[0] ?? "{}") as Record<
      string,
      unknown
    >;
    expect(parsedInfo.app).toBe("petdex");
    expect(parsedInfo.level).toBe("info");
    expect(parsedInfo.attributes).toEqual({
      authorization: "[REDACTED]",
      slug: "mochi",
    });

    logger.error("pet.failed", {
      error: new Error("Boom Bearer secret123456"),
    });
    expect(stderrLines).toHaveLength(1);
    const parsedErr = JSON.parse(stderrLines[0] ?? "{}") as {
      error: { message: string };
    };
    expect(parsedErr.error.message).toBe("Boom Bearer [REDACTED]");

    const ok = await logger.shipEvent(infoRec);
    expect(ok).toBe(true);
    expect(shipped.length).toBeGreaterThanOrEqual(1);
    const last = shipped[shipped.length - 1];
    expect(last?.url).toBe("https://ingest.crafter.ing/events");
    expect((last?.init.headers as Record<string, string>).authorization).toBe(
      "Bearer secret-ingest-tok",
    );

    const failingFetch = (async () => {
      throw new Error("network down");
    }) as unknown as typeof fetch;

    const failed = await shipEvent(infoRec, {
      ingestUrl: "https://ingest.crafter.ing/events",
      fetchImpl: failingFetch,
    });
    expect(failed).toBe(false);
  });
});

describe("MCP OpenTelemetry spans", () => {
  test("emits SERVER span for registered tools/call with SEP-414 links and authOutcome", () => {
    const parentCtx = { req: "http-root" };
    const otel = installMockOtel(parentCtx);
    cleanup = otel.restore;

    const req = new Request("https://api.crafter.ing/mcp", {
      method: "POST",
      headers: {
        "user-agent": "Claude-User/1.0 (sensitive-token)",
      },
    });

    const telemetry = startMcpMessageTelemetry(
      req,
      {
        jsonrpc: "2.0",
        id: 42,
        method: "tools/call",
        params: {
          name: "search_docs",
          arguments: { q: "otel" },
          _meta: {
            [META_PROTOCOL_VERSION]: "2026-07-28",
            traceparent:
              "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            tracestate: "congo=t61rcWkgMzE",
          },
        },
      },
      {
        route: "api/mcp",
        authOutcome: "authorized",
        registeredTools: new Set(["search_docs"]),
      },
    );

    telemetry.recordResult({ content: [{ type: "text", text: "ok" }] });

    expect(otel.spans).toHaveLength(1);
    const span = otel.spans[0];
    expect(span?.name).toBe("tools/call search_docs");
    expect(span?.kind).toBe(SPAN_KIND_SERVER);
    expect(span?.ended).toBe(true);
    expect(span?.status).toBeUndefined();
    expect(span?.parentContext).toBe(parentCtx);
    expect(span?.attributes).toEqual({
      "mcp.method.name": "tools/call",
      "gen_ai.operation.name": "execute_tool",
      "gen_ai.tool.name": "search_docs",
      "jsonrpc.request.id": "42",
      "mcp.protocol.version": "2026-07-28",
      [VERCEL_RPC_ATTRIBUTES.route]: "api/mcp",
      [VERCEL_RPC_ATTRIBUTES.clientName]: "claude",
      [VERCEL_RPC_ATTRIBUTES.authOutcome]: "authorized",
      [VERCEL_RPC_ATTRIBUTES.outcome]: "success",
    });
    expect(span?.links).toHaveLength(1);
    expect(span?.links?.[0]?.context.traceId).toBe(
      "4bf92f3577b34da6a3ce929d0e0e4736",
    );
  });

  test("omits unregistered tools/prompts and classifies tool errors + JSON-RPC errors", () => {
    const otel = installMockOtel();
    cleanup = otel.restore;

    const req = new Request("https://api.crafter.ing/mcp", {
      method: "POST",
      headers: {
        "user-agent": "Cursor/0.50",
        "mcp-protocol-version": "2025-11-25",
      },
    });

    const t1 = startMcpMessageTelemetry(
      req,
      {
        jsonrpc: "2.0",
        id: "1",
        method: "tools/call",
        params: { name: "attacker_tool" },
      },
      { registeredTools: new Set(["safe_tool"]) },
    );
    t1.recordJsonRpcError(-32602);

    const t2 = startMcpMessageTelemetry(
      req,
      {
        jsonrpc: "2.0",
        id: "2",
        method: "tools/call",
        params: { name: "safe_tool" },
      },
      {
        registeredTools: new Set(["safe_tool"]),
        classifyToolError: (res) =>
          res.code === "UPSTREAM_TIMEOUT"
            ? { outcome: "api_error", errorType: "upstream_timeout" }
            : undefined,
      },
    );
    t2.recordResult({ isError: true, code: "UPSTREAM_TIMEOUT" });

    const t3 = startMcpMessageTelemetry(
      req,
      {
        jsonrpc: "2.0",
        id: "3",
        method: "prompts/get",
        params: { name: "audit_budget" },
      },
      { registeredPrompts: new Set(["audit_budget"]) },
    );
    t3.recordResult({ messages: [] });

    expect(otel.spans).toHaveLength(3);
    expect(otel.spans[0]?.name).toBe("tools/call");
    expect(otel.spans[0]?.attributes["gen_ai.tool.name"]).toBeUndefined();
    expect(otel.spans[0]?.attributes[VERCEL_RPC_ATTRIBUTES.outcome]).toBe(
      "request_error",
    );
    expect(otel.spans[0]?.status).toBeUndefined();

    expect(otel.spans[1]?.name).toBe("tools/call safe_tool");
    expect(otel.spans[1]?.attributes[VERCEL_RPC_ATTRIBUTES.outcome]).toBe(
      "api_error",
    );
    expect(otel.spans[1]?.attributes["error.type"]).toBe("upstream_timeout");
    expect(otel.spans[1]?.status).toEqual({ code: SPAN_STATUS_ERROR });

    expect(otel.spans[2]?.name).toBe("prompts/get audit_budget");
    expect(otel.spans[2]?.attributes["gen_ai.prompt.name"]).toBe(
      "audit_budget",
    );
  });

  test("records generalized MCP error spans and maps bounded vocabularies", () => {
    const otel = installMockOtel();
    cleanup = otel.restore;

    const req = new Request("https://api.crafter.ing/mcp", {
      method: "POST",
      headers: { "user-agent": "claude-code/2.1.0" },
    });

    recordMcpErrorSpan(
      req,
      JSON.stringify({
        jsonrpc: "2.0",
        id: 9,
        method: "tools/call",
        params: { name: "query_db" },
      }),
      -32000,
      { outcome: "api_error", errorType: "upstream_blocked" },
      { registeredTools: new Set(["query_db"]) },
    );

    recordMcpErrorSpan(req, "{invalid json", -32000, {
      outcome: "api_error",
      errorType: "upstream_blocked",
    });

    expect(otel.spans).toHaveLength(1);
    expect(otel.spans[0]?.name).toBe("tools/call query_db");
    expect(otel.spans[0]?.attributes["rpc.response.status_code"]).toBe(
      "-32000",
    );
    expect(otel.spans[0]?.status).toEqual({ code: SPAN_STATUS_ERROR });

    expect(mcpClientName("codex-cli/0.5")).toBe("codex");
    expect(mcpClientName("undici", "Cursor")).toBe("cursor");
    expect(mcpClientName("unknown-bot")).toBe("other");
    expect(knownMcpMethod("tools/call")).toBe("tools/call");
    expect(knownMcpMethod("custom/op", new Set(["custom/op"]))).toBe(
      "custom/op",
    );
    expect(knownMcpMethod("evil/op")).toBe("other");
  });

  test("handles notifications, cancellations, elicitations, initialize negotiation, default tool_error, and absent OTel API", () => {
    const req = new Request("https://api.crafter.ing/mcp", {
      method: "POST",
      headers: { "user-agent": "Bun/1.3" },
    });

    const registry = globalThis as Record<symbol, unknown>;
    const prev = registry[GLOBAL_OTEL_API_KEY];
    Reflect.deleteProperty(registry, GLOBAL_OTEL_API_KEY);
    try {
      const noop = startMcpMessageTelemetry(req, {
        jsonrpc: "2.0",
        id: 1,
        method: "ping",
      });
      expect(() => noop.recordResult({})).not.toThrow();
    } finally {
      if (prev !== undefined) {
        registry[GLOBAL_OTEL_API_KEY] = prev;
      }
    }

    const otel = installMockOtel();
    cleanup = otel.restore;

    const notif = startMcpMessageTelemetry(req, {
      jsonrpc: "2.0",
      method: "notifications/initialized",
    });
    notif.recordNotification();

    const init = startMcpMessageTelemetry(req, {
      jsonrpc: "2.0",
      id: 10,
      method: "initialize",
      params: { clientInfo: { name: "claude-code" } },
    });
    init.recordResult({ protocolVersion: "2026-07-28" });

    const elicit = startMcpMessageTelemetry(req, {
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: { name: "auth_tool" },
    });
    elicit.recordJsonRpcError(-32042);

    const cancelled = startMcpMessageTelemetry(req, {
      jsonrpc: "2.0",
      id: 12,
      method: "tools/list",
    });
    cancelled.recordCancelled();

    const defaultToolErr = startMcpMessageTelemetry(req, {
      jsonrpc: "2.0",
      id: 13,
      method: "tools/call",
      params: { name: "run" },
    });
    defaultToolErr.recordResult({ isError: true });

    expect(otel.spans).toHaveLength(5);
    expect(otel.spans[0]?.attributes["jsonrpc.request.id"]).toBeUndefined();
    expect(otel.spans[0]?.attributes[VERCEL_RPC_ATTRIBUTES.outcome]).toBe(
      "success",
    );
    expect(otel.spans[1]?.attributes["mcp.protocol.version"]).toBe(
      "2026-07-28",
    );
    expect(otel.spans[1]?.attributes[VERCEL_RPC_ATTRIBUTES.clientName]).toBe(
      "claude-code",
    );
    expect(otel.spans[2]?.attributes[VERCEL_RPC_ATTRIBUTES.outcome]).toBe(
      "input_required",
    );
    expect(otel.spans[2]?.status).toBeUndefined();
    expect(otel.spans[3]?.attributes["error.type"]).toBe("cancelled");
    expect(otel.spans[4]?.attributes[VERCEL_RPC_ATTRIBUTES.outcome]).toBe(
      "tool_error",
    );
    expect(otel.spans[4]?.status).toEqual({ code: SPAN_STATUS_ERROR });
  });
});

describe("Next.js telemetry helpers", () => {
  test("RedactRequestHeadersSpanProcessor removes http.user_agent and http.referer", async () => {
    const processor = new RedactRequestHeadersSpanProcessor();
    const span = {
      attributes: {
        "http.user_agent": "Mozilla/5.0",
        "http.referer": "https://secret.example/token",
        "http.method": "GET",
      } as Record<string, unknown>,
    };
    processor.onStart(span);
    expect(span.attributes["http.user_agent"]).toBeUndefined();
    expect(span.attributes["http.referer"]).toBeUndefined();
    expect(span.attributes["http.method"]).toBe("GET");
    await processor.forceFlush();
    await processor.shutdown();
  });

  test("buildCrafterOtelConfig preserves auto spanProcessor and supports OTLP dual-export", () => {
    const defaultConfig = buildCrafterOtelConfig({ serviceName: "petdex" });
    expect(defaultConfig.serviceName).toBe("petdex");
    expect(defaultConfig.spanProcessors).toHaveLength(2);
    expect(defaultConfig.spanProcessors?.[0]).toBeInstanceOf(
      RedactRequestHeadersSpanProcessor,
    );
    expect(defaultConfig.spanProcessors?.[1]).toBe("auto");
    expect(defaultConfig.traceExporter).toBeUndefined();

    process.env.CRAFTER_OTLP_TRACES_URL = "https://otlp.crafter.ing/v1/traces";
    const dualConfig = buildCrafterOtelConfig({
      serviceName: "petdex",
      redactRequestHeaders: false,
      otlpHeaders: { Authorization: "Bearer tok" },
    });
    expect(dualConfig.spanProcessors).toEqual(["auto"]);
    expect(dualConfig.traceExporter).toBeInstanceOf(OTLPHttpJsonTraceExporter);

    Reflect.deleteProperty(process.env, "CRAFTER_OTLP_TRACES_URL");
    process.env.OTLP_TRACES_URL = "https://fallback.crafter.ing/v1/traces";
    const fallbackConfig = buildCrafterOtelConfig({ serviceName: "petdex" });
    expect(fallbackConfig.traceExporter).toBeInstanceOf(
      OTLPHttpJsonTraceExporter,
    );

    expect(() =>
      registerCrafterTelemetry({ serviceName: "telemetry-test" }),
    ).not.toThrow();
  });

  test("createOnRequestError logs canonical JSON with fingerprint and ships sanitized beacon", async () => {
    const stderrLines: string[] = [];
    const shipped: Array<{ url: string; body: Record<string, unknown> }> = [];

    const handler = createOnRequestError({
      app: "petdex",
      repo: "crafter-station/petdex",
      release: "sha-123",
      ingestUrl: "https://ingest.crafter.ing/errors",
      ingestToken: "tok-1",
      writeStderr: (line) => stderrLines.push(line),
      fetchImpl: (async (url: RequestInfo | URL, init?: RequestInit) => {
        shipped.push({
          url: String(url),
          body: JSON.parse(String(init?.body ?? "{}")) as Record<
            string,
            unknown
          >,
        });
        return new Response(null, { status: 200 });
      }) as typeof fetch,
    });

    const err = Object.assign(new Error("DB failed"), { digest: "NEXT_123" });
    await handler(
      err,
      {
        path: "/api/pets/42?token=secret123",
        method: "POST",
        headers: {
          traceparent:
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
          "user-agent": "curl/8.7.1",
        },
      },
      {
        routerKind: "App Router",
        routePath: "/api/pets/[id]",
        routeType: "route",
      },
    );

    expect(stderrLines).toHaveLength(1);
    const logged = JSON.parse(stderrLines[0] ?? "{}") as Record<
      string,
      unknown
    >;
    expect(logged.event).toBe("next.request.error");
    expect(logged.traceId).toBe("4bf92f3577b34da6a3ce929d0e0e4736");
    expect(logged.route).toBe("/api/pets/[id]");
    expect(logged.fingerprint).toMatch(/^[0-9a-f]{16}$/);
    expect((logged.attributes as Record<string, unknown>).digest).toBe(
      "NEXT_123",
    );
    expect((logged.attributes as Record<string, unknown>).path).toBe(
      "/api/pets/42?token=REDACTED",
    );

    expect(shipped).toHaveLength(1);
    expect(shipped[0]?.url).toBe("https://ingest.crafter.ing/errors");
    expect(shipped[0]?.body.fingerprint).toBe(logged.fingerprint);
  });
});

describe("AI SDK telemetry helper", () => {
  test("returns safe-by-default experimental_telemetry config", () => {
    expect(crafterAiTelemetry("chat.reply")).toEqual({
      isEnabled: true,
      functionId: "chat.reply",
      recordInputs: false,
      recordOutputs: false,
    });

    expect(
      crafterAiTelemetry("chat.reply", {
        app: "amigable",
        release: "0.2.0",
        recordInputs: true,
        metadata: { tier: "pro", retries: 2 },
      }),
    ).toEqual({
      isEnabled: true,
      functionId: "chat.reply",
      recordInputs: true,
      recordOutputs: false,
      metadata: {
        "crafter.app": "amigable",
        "crafter.release": "0.2.0",
        tier: "pro",
        retries: 2,
      },
    });
  });
});

describe("Astro telemetry middleware", () => {
  test("propagates or creates traceparent, stamps x-trace-id, normalizes route, and reports errors", async () => {
    const stderrLines: string[] = [];
    const shipped: Array<Record<string, unknown>> = [];

    const middleware = createAstroTelemetryMiddleware({
      app: "docs",
      repo: "crafter-station/docs",
      ingestUrl: "https://ingest.crafter.ing/errors",
      writeStderr: (line) => stderrLines.push(line),
      fetchImpl: (async (_url: RequestInfo | URL, init?: RequestInit) => {
        shipped.push(
          JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>,
        );
        return new Response(null, { status: 200 });
      }) as typeof fetch,
    });

    const locals1: Record<string, unknown> = {};
    const res1 = await middleware(
      {
        request: new Request("https://docs.crafter.ing/posts/2026-12-07/42", {
          headers: {
            traceparent:
              "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
          },
        }),
        url: new URL("https://docs.crafter.ing/posts/2026-12-07/42"),
        locals: locals1,
      },
      async () => new Response("ok"),
    );

    expect(res1.headers.get("x-trace-id")).toBe(
      "4bf92f3577b34da6a3ce929d0e0e4736",
    );
    expect(locals1.route).toBe("/posts/:date/:id");

    const locals2: Record<string, unknown> = {};
    const res2 = await middleware(
      {
        request: new Request("https://docs.crafter.ing/"),
        url: new URL("https://docs.crafter.ing/"),
        locals: locals2,
      },
      async () => Response.redirect("https://docs.crafter.ing/home", 302),
    );
    expect(res2.headers.get("x-trace-id")).toMatch(/^[0-9a-f]{32}$/);

    await expect(
      middleware(
        {
          request: new Request(
            "https://docs.crafter.ing/api/items/99?token=secret",
          ),
          url: new URL("https://docs.crafter.ing/api/items/99?token=secret"),
          locals: {},
        },
        async () => {
          throw new Error("astro boom");
        },
      ),
    ).rejects.toThrow("astro boom");

    expect(stderrLines).toHaveLength(1);
    const logged = JSON.parse(stderrLines[0] ?? "{}") as Record<
      string,
      unknown
    >;
    expect(logged.event).toBe("astro.request.error");
    expect(logged.route).toBe("/api/items/:id");
    expect(logged.fingerprint).toMatch(/^[0-9a-f]{16}$/);
    expect((logged.attributes as Record<string, unknown>).url).toBe(
      "https://docs.crafter.ing/api/items/99?token=REDACTED",
    );
    expect(shipped).toHaveLength(1);
  });
});

describe("Client beacon helper", () => {
  test("injects trace headers, uses sendBeacon without token, fetch with token, and respects CRAFTER_TELEMETRY=0", async () => {
    const beacons: Array<{ url: string; data: unknown }> = [];
    const client = createTelemetryClient({
      app: "petdex-web",
      release: "2.0.0",
      platform: "web",
      endpoint: "https://ingest.crafter.ing/v1/events",
      sendBeaconImpl: (url, data) => {
        beacons.push({ url, data });
        return true;
      },
    });

    const headers = client.traceHeaders();
    expect(
      parseTraceparent(headers[CRAFTER_HEADERS.traceparent]),
    ).toBeDefined();
    expect(headers[CRAFTER_HEADERS.app]).toBe("petdex-web");
    expect(headers[CRAFTER_HEADERS.release]).toBe("2.0.0");
    expect(headers[CRAFTER_HEADERS.platform]).toBe("web");

    expect(await client.track("cta.clicked", { secret: "hide-me" })).toBe(true);
    expect(beacons).toHaveLength(1);

    let fallbackFetched = false;
    const fallbackClient = createTelemetryClient({
      app: "petdex-web",
      platform: "web",
      endpoint: "https://ingest.crafter.ing/v1/events",
      sendBeaconImpl: () => false,
      fetchImpl: (async () => {
        fallbackFetched = true;
        return new Response(null, { status: 200 });
      }) as unknown as typeof fetch,
    });
    expect(await fallbackClient.track("beacon.fallback")).toBe(true);
    expect(fallbackFetched).toBe(true);

    const fetched: Array<{
      headers: Record<string, string>;
      body: Record<string, unknown>;
      keepalive?: boolean;
    }> = [];
    const authedClient = createTelemetryClient({
      app: "crafter-cli",
      platform: "cli",
      endpoint: "https://ingest.crafter.ing/v1/events",
      token: "cli-tok",
      fetchImpl: (async (_url: RequestInfo | URL, init?: RequestInit) => {
        fetched.push({
          headers: (init?.headers ?? {}) as Record<string, string>,
          body: JSON.parse(String(init?.body ?? "{}")) as Record<
            string,
            unknown
          >,
          keepalive: init?.keepalive,
        });
        return new Response(null, { status: 202 });
      }) as typeof fetch,
    });

    expect(
      await authedClient.captureError(new Error("CLI failure"), {
        route: "/sync",
        attributes: { apiKey: "secret-key" },
      }),
    ).toBe(true);
    expect(fetched).toHaveLength(1);
    expect(fetched[0]?.keepalive).toBe(true);
    expect(fetched[0]?.headers.authorization).toBe("Bearer cli-tok");
    expect(
      (fetched[0]?.body.attributes as Record<string, unknown>).apiKey,
    ).toBe("[REDACTED]");

    process.env.CRAFTER_TELEMETRY = "0";
    expect(authedClient.isEnabled()).toBe(false);
    expect(await authedClient.track("ignored")).toBe(false);
    expect(fetched).toHaveLength(1);
  });

  test("root barrel re-exports core, mcp, ai, and client without next", () => {
    expect(typeof rootBarrel.normalizeRoute).toBe("function");
    expect(typeof rootBarrel.startMcpMessageTelemetry).toBe("function");
    expect(typeof rootBarrel.crafterAiTelemetry).toBe("function");
    expect(typeof rootBarrel.createTelemetryClient).toBe("function");
    expect("registerCrafterTelemetry" in rootBarrel).toBe(false);
  });
});
