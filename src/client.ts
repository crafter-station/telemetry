import {
  CRAFTER_HEADERS,
  type CrafterPlatform,
  createTraceparent,
  parseTraceparent,
  redactRecord,
  redactString,
} from "./shared.js";

export interface TelemetryClientConfig {
  app: string;
  release?: string;
  platform: CrafterPlatform;
  endpoint: string;
  token?: string;
  enabled?: boolean;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  sendBeaconImpl?: (url: string, data?: BodyInit | null) => boolean;
}

export interface TelemetryErrorContext {
  event?: string;
  route?: string;
  attributes?: Record<string, unknown>;
  traceparent?: string;
}

export interface TelemetryClient {
  isEnabled(): boolean;
  traceHeaders(parentTraceparent?: string): Record<string, string>;
  track(
    event: string,
    attributes?: Record<string, unknown>,
    opts?: { traceparent?: string },
  ): Promise<boolean>;
  captureError(
    error: unknown,
    context?: TelemetryErrorContext,
  ): Promise<boolean>;
}

function isEnvTelemetryDisabled(): boolean {
  const proc = (
    globalThis as { process?: { env?: Record<string, string | undefined> } }
  ).process;
  const raw = proc?.env?.CRAFTER_TELEMETRY?.trim().toLowerCase();
  return raw === "0" || raw === "false";
}

function serializeClientError(error: unknown): {
  name: string;
  message: string;
  stack?: string;
} {
  if (error instanceof Error) {
    return {
      name: error.name || "Error",
      message: redactString(error.message || ""),
      ...(error.stack ? { stack: redactString(error.stack) } : {}),
    };
  }
  return {
    name: "Error",
    message: redactString(String(error)),
  };
}

export function createTelemetryClient(
  config: TelemetryClientConfig,
): TelemetryClient {
  const isEnabled = (): boolean => {
    if (config.enabled === false) return false;
    return !isEnvTelemetryDisabled();
  };

  const traceHeaders = (parentTraceparent?: string): Record<string, string> => {
    const traceparent =
      parentTraceparent && parseTraceparent(parentTraceparent)
        ? parentTraceparent.trim()
        : createTraceparent(true);

    return {
      [CRAFTER_HEADERS.traceparent]: traceparent,
      [CRAFTER_HEADERS.app]: config.app,
      [CRAFTER_HEADERS.platform]: config.platform,
      ...(config.release ? { [CRAFTER_HEADERS.release]: config.release } : {}),
    };
  };

  const sendPayload = async (
    payload: Record<string, unknown>,
    headers: Record<string, string>,
  ): Promise<boolean> => {
    if (!isEnabled()) return false;
    const endpoint = config.endpoint.trim();
    if (!endpoint) return false;

    try {
      const body = JSON.stringify(redactRecord(payload));

      if (!config.token) {
        const beacon =
          config.sendBeaconImpl ??
          (typeof navigator !== "undefined" &&
          typeof navigator.sendBeacon === "function"
            ? navigator.sendBeacon.bind(navigator)
            : undefined);

        if (beacon) {
          const data: BodyInit =
            typeof Blob !== "undefined"
              ? new Blob([body], { type: "application/json" })
              : body;
          if (beacon(endpoint, data)) {
            return true;
          }
        }
      }

      const fetchImpl = config.fetchImpl ?? globalThis.fetch;
      if (typeof fetchImpl !== "function") return false;

      const requestHeaders: Record<string, string> = {
        "content-type": "application/json",
        ...headers,
        ...(config.token ? { authorization: `Bearer ${config.token}` } : {}),
      };

      const signal =
        typeof AbortSignal !== "undefined" &&
        typeof AbortSignal.timeout === "function"
          ? AbortSignal.timeout(config.timeoutMs ?? 2000)
          : undefined;

      const response = await fetchImpl(endpoint, {
        method: "POST",
        headers: requestHeaders,
        body,
        keepalive: true,
        ...(signal ? { signal } : {}),
      });
      return response.ok;
    } catch {
      return false;
    }
  };

  return {
    isEnabled,
    traceHeaders,
    async track(event, attributes, opts) {
      if (!isEnabled()) return false;
      const headers = traceHeaders(opts?.traceparent);
      const parsed = parseTraceparent(headers[CRAFTER_HEADERS.traceparent]);
      return sendPayload(
        {
          timestamp: new Date().toISOString(),
          level: "info",
          app: config.app,
          ...(config.release ? { release: config.release } : {}),
          platform: config.platform,
          event,
          ...(parsed ? { traceId: parsed.traceId, spanId: parsed.spanId } : {}),
          ...(attributes !== undefined ? { attributes } : {}),
        },
        headers,
      );
    },
    async captureError(error, context = {}) {
      if (!isEnabled()) return false;
      const headers = traceHeaders(context.traceparent);
      const parsed = parseTraceparent(headers[CRAFTER_HEADERS.traceparent]);
      return sendPayload(
        {
          timestamp: new Date().toISOString(),
          level: "error",
          app: config.app,
          ...(config.release ? { release: config.release } : {}),
          platform: config.platform,
          event: context.event ?? "client.error",
          ...(context.route ? { route: context.route } : {}),
          ...(parsed ? { traceId: parsed.traceId, spanId: parsed.spanId } : {}),
          error: serializeClientError(error),
          ...(context.attributes !== undefined
            ? { attributes: context.attributes }
            : {}),
        },
        headers,
      );
    },
  };
}
