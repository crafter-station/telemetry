import {
  type Configuration,
  OTLPHttpJsonTraceExporter,
  registerOTel,
} from "@vercel/otel";
import {
  CRAFTER_HEADERS,
  type CanonicalLogRecord,
  classifyTrafficSource,
  computeErrorFingerprint,
  createCrafterLogger,
  normalizeRoute,
  parseTraceparent,
  redactUrl,
  shipEvent,
} from "./core.js";

type SpanProcessorOrName = NonNullable<Configuration["spanProcessors"]>[number];

const DEFAULT_REDACTED_ATTRIBUTES = [
  "http.user_agent",
  "http.referer",
] as const;

export class RedactRequestHeadersSpanProcessor {
  private readonly redactedAttributes: readonly string[];

  constructor(extraAttributes: readonly string[] = []) {
    this.redactedAttributes = [
      ...DEFAULT_REDACTED_ATTRIBUTES,
      ...extraAttributes,
    ];
  }

  onStart(span: { attributes: Record<string, unknown> }): void {
    for (const key of this.redactedAttributes) {
      delete span.attributes[key];
    }
  }

  onEnd(): void {}

  forceFlush(): Promise<void> {
    return Promise.resolve();
  }

  shutdown(): Promise<void> {
    return Promise.resolve();
  }
}

export interface RegisterCrafterTelemetryOptions {
  serviceName?: string;
  redactRequestHeaders?: boolean;
  otlpTracesUrl?: string;
  otlpHeaders?: Record<string, string>;
  configuration?: Configuration;
}

export function buildCrafterOtelConfig(
  opts: RegisterCrafterTelemetryOptions = {},
): Configuration {
  const baseConfig = opts.configuration ?? {};
  const serviceName =
    opts.serviceName ??
    baseConfig.serviceName ??
    process.env.OTEL_SERVICE_NAME ??
    process.env.VERCEL_PROJECT_NAME ??
    "crafter-app";

  const spanProcessors: SpanProcessorOrName[] = [];
  if (opts.redactRequestHeaders !== false) {
    spanProcessors.push(
      new RedactRequestHeadersSpanProcessor() as unknown as SpanProcessorOrName,
    );
  }
  if (baseConfig.spanProcessors) {
    for (const processor of baseConfig.spanProcessors) {
      spanProcessors.push(processor);
    }
  }
  if (!spanProcessors.includes("auto")) {
    spanProcessors.push("auto");
  }

  const resolvedOtlpUrl =
    opts.otlpTracesUrl?.trim() ||
    process.env.CRAFTER_OTLP_TRACES_URL?.trim() ||
    process.env.OTLP_TRACES_URL?.trim() ||
    undefined;

  const traceExporter = opts.otlpTracesUrl?.trim()
    ? new OTLPHttpJsonTraceExporter({
        url: opts.otlpTracesUrl.trim(),
        ...(opts.otlpHeaders ? { headers: opts.otlpHeaders } : {}),
      })
    : (baseConfig.traceExporter ??
      (resolvedOtlpUrl
        ? new OTLPHttpJsonTraceExporter({
            url: resolvedOtlpUrl,
            ...(opts.otlpHeaders ? { headers: opts.otlpHeaders } : {}),
          })
        : undefined));

  return {
    ...baseConfig,
    serviceName,
    spanProcessors,
    ...(traceExporter ? { traceExporter } : {}),
  };
}

export function registerCrafterTelemetry(
  opts: RegisterCrafterTelemetryOptions = {},
): void {
  registerOTel(buildCrafterOtelConfig(opts));
}

export interface NextRequestErrorInfo {
  path: string;
  method: string;
  headers: Record<string, string | string[] | undefined>;
}

export interface NextRequestErrorContext {
  routerKind: string;
  routePath: string;
  routeType: string;
  renderSource?: string;
  revalidateReason?: string;
  renderType?: string;
}

export interface CreateOnRequestErrorOptions {
  app: string;
  repo: string;
  release?: string;
  ingestUrl?: string;
  ingestToken?: string;
  timeoutMs?: number;
  writeStderr?: (line: string) => void;
  fetchImpl?: typeof fetch;
}

export type OnRequestErrorHandler = (
  error: unknown,
  request: NextRequestErrorInfo,
  context: NextRequestErrorContext,
) => Promise<void>;

function flattenHeaders(
  headers: Record<string, string | string[] | undefined>,
): Record<string, string | undefined> {
  const flat: Record<string, string | undefined> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (Array.isArray(value)) {
      flat[key.toLowerCase()] = value.join(", ");
    } else if (typeof value === "string") {
      flat[key.toLowerCase()] = value;
    }
  }
  return flat;
}

export function createOnRequestError(
  opts: CreateOnRequestErrorOptions,
): OnRequestErrorHandler {
  const logger = createCrafterLogger({
    app: opts.app,
    repo: opts.repo,
    release: opts.release,
    platform: "web",
    writeStderr: opts.writeStderr,
  });

  return async function onRequestError(error, request, context) {
    try {
      const flatHeaders = flattenHeaders(request.headers);
      const parsedTrace = parseTraceparent(
        flatHeaders[CRAFTER_HEADERS.traceparent],
      );
      const route = normalizeRoute(context.routePath || request.path);
      const trafficSource = classifyTrafficSource(flatHeaders);
      const errorName =
        error instanceof Error ? error.name || "Error" : "Error";
      const stack = error instanceof Error ? error.stack : undefined;
      const digest =
        typeof error === "object" &&
        error !== null &&
        "digest" in error &&
        typeof (error as { digest?: unknown }).digest === "string"
          ? (error as { digest: string }).digest
          : undefined;

      const fingerprint = computeErrorFingerprint({
        repo: opts.repo,
        route,
        errorName,
        stack,
      });

      const record: CanonicalLogRecord = logger.error("next.request.error", {
        route,
        method: request.method,
        traceId: parsedTrace?.traceId,
        spanId: parsedTrace?.spanId,
        trafficSource,
        fingerprint,
        error,
        attributes: {
          routerKind: context.routerKind,
          routeType: context.routeType,
          ...(context.renderSource
            ? { renderSource: context.renderSource }
            : {}),
          ...(context.revalidateReason
            ? { revalidateReason: context.revalidateReason }
            : {}),
          ...(context.renderType ? { renderType: context.renderType } : {}),
          ...(digest ? { digest } : {}),
          path: redactUrl(request.path),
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
    } catch {
      return;
    }
  };
}
