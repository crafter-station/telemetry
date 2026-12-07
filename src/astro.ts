import {
  CRAFTER_HEADERS,
  type CanonicalLogRecord,
  classifyTrafficSource,
  computeErrorFingerprint,
  createCrafterLogger,
  createTraceparent,
  normalizeRoute,
  parseTraceparent,
  redactUrl,
  shipEvent,
} from "./core.js";

export interface AstroMiddlewareContext {
  request: Request;
  url: URL;
  locals: Record<string, unknown>;
}

export type AstroMiddlewareNext = () => Promise<Response>;

export type AstroTelemetryMiddleware = (
  context: AstroMiddlewareContext,
  next: AstroMiddlewareNext,
) => Promise<Response>;

export interface CreateAstroTelemetryMiddlewareOptions {
  app: string;
  repo: string;
  release?: string;
  ingestUrl?: string;
  ingestToken?: string;
  timeoutMs?: number;
  writeStdout?: (line: string) => void;
  writeStderr?: (line: string) => void;
  fetchImpl?: typeof fetch;
}

function attachTraceHeader(response: Response, traceId: string): Response {
  try {
    response.headers.set("x-trace-id", traceId);
    return response;
  } catch {
    const headers = new Headers(response.headers);
    headers.set("x-trace-id", traceId);
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  }
}

export function createAstroTelemetryMiddleware(
  opts: CreateAstroTelemetryMiddlewareOptions,
): AstroTelemetryMiddleware {
  const logger = createCrafterLogger({
    app: opts.app,
    repo: opts.repo,
    release: opts.release,
    platform: "web",
    writeStdout: opts.writeStdout,
    writeStderr: opts.writeStderr,
  });

  return async function astroTelemetryMiddleware(context, next) {
    const startTime = Date.now();
    const incomingTraceparent = context.request.headers.get(
      CRAFTER_HEADERS.traceparent,
    );
    const parsedIncoming = parseTraceparent(incomingTraceparent);
    const traceparent = parsedIncoming
      ? (incomingTraceparent?.trim() ?? createTraceparent(true))
      : createTraceparent(true);
    const parsed = parsedIncoming ?? parseTraceparent(traceparent);
    const traceId = parsed?.traceId ?? "";
    const spanId = parsed?.spanId;
    const route = normalizeRoute(context.url.pathname);
    const trafficSource = classifyTrafficSource(context.request.headers);

    if (context.locals && typeof context.locals === "object") {
      context.locals.traceId = traceId;
      context.locals.traceparent = traceparent;
      context.locals.route = route;
    }

    try {
      const response = await next();
      return traceId ? attachTraceHeader(response, traceId) : response;
    } catch (error) {
      const durationMs = Date.now() - startTime;
      const errorName =
        error instanceof Error ? error.name || "Error" : "Error";
      const stack = error instanceof Error ? error.stack : undefined;
      const fingerprint = computeErrorFingerprint({
        repo: opts.repo,
        route,
        errorName,
        stack,
      });

      const record: CanonicalLogRecord = logger.error("astro.request.error", {
        route,
        method: context.request.method,
        durationMs,
        traceId: traceId || undefined,
        spanId,
        trafficSource,
        fingerprint,
        error,
        attributes: {
          url: redactUrl(context.url.toString()),
        },
      });

      if (opts.ingestUrl) {
        await shipEvent(record, {
          ingestUrl: opts.ingestUrl,
          ingestToken: opts.ingestToken,
          timeoutMs: opts.timeoutMs ?? 2000,
          fetchImpl: opts.fetchImpl,
        });
      }

      throw error;
    }
  };
}
