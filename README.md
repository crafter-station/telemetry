# @crafter/telemetry

Zero-dependency observability primitives for Crafter Station services, MCP servers, Next.js apps, Astro apps, AI SDK calls, browser/Expo/CLI clients, and Swift apps.

## Install

```bash
bun add @crafter/telemetry
```

Optional peer dependencies (only needed if you import `@crafter/telemetry/next`):

```bash
bun add @vercel/otel @opentelemetry/api
```

## Subpath Exports

| Entrypoint | Purpose | Runtime dependencies |
| --- | --- | --- |
| `@crafter/telemetry` | Barrel export (`core`, `mcp`, `ai`, `client`, `feedback`) | None |
| `@crafter/telemetry/core` | Route normalization, traffic classification, redaction, W3C traceparent/tracestate, causal error fingerprinting, daily IP hashing, canonical JSON logger + fail-open event shipper, pure-TS SHA-256/HMAC crypto | None |
| `@crafter/telemetry/mcp` | Zero-dependency OpenTelemetry MCP `SERVER` span emitter (SEP-414 traceparent links, bounded client vocabulary, 6-state `RpcOutcome`, synthetic-probe policy) | None |
| `@crafter/telemetry/next` | `@vercel/otel` wrapper with `RedactRequestHeadersSpanProcessor`, `"auto"` span processor preservation, optional OTLP dual-export, and Next.js 15/16 `onRequestError` handler | `@vercel/otel` (optional peer) |
| `@crafter/telemetry/ai` | Safe-by-default Vercel AI SDK `experimental_telemetry` builder (`recordInputs: false`, `recordOutputs: false`) | None |
| `@crafter/telemetry/astro` | Astro middleware that propagates/creates `traceparent`, stamps `x-trace-id`, normalizes routes, and reports unhandled errors | None |
| `@crafter/telemetry/client` | Browser, Expo, and CLI beacon helper (`traceHeaders`, `sendBeacon` / `fetch keepalive`, `CRAFTER_TELEMETRY=0` opt-out) | None |
| `@crafter/telemetry/feedback` | `crafter.feedback/v1` validator, PII redaction, query-context sanitizer, dedupe keys, HMAC-SHA256 signing/verification, relay helper | None |
| `swift/CrafterTelemetry.swift` | Zero-dependency Swift companion (`URLRequest` header injector + async error beacon) | Foundation only |

Every JS entrypoint is pure TypeScript with zero `dependencies` and zero `node:` imports, so it runs unchanged on Node, Bun, Edge, and Cloudflare Workers.

## Usage

### Next.js (`src/instrumentation.ts`)

```ts
import {
  createOnRequestError,
  registerCrafterTelemetry,
} from "@crafter/telemetry/next";

export function register() {
  registerCrafterTelemetry({
    serviceName: "my-app",
    otlpTracesUrl: process.env.CRAFTER_OTLP_TRACES_URL,
    otlpHeaders: process.env.CRAFTER_OTLP_TOKEN
      ? { Authorization: `Bearer ${process.env.CRAFTER_OTLP_TOKEN}` }
      : undefined,
  });
}

export const onRequestError = createOnRequestError({
  app: "my-app",
  repo: "crafter-station/my-app",
  release: process.env.VERCEL_GIT_COMMIT_SHA,
  ingestUrl: process.env.CRAFTER_INGEST_URL,
  ingestToken: process.env.CRAFTER_INGEST_TOKEN,
});
```

### MCP Server (`@crafter/telemetry/mcp`)

```ts
import {
  recordMcpErrorSpan,
  startMcpMessageTelemetry,
} from "@crafter/telemetry/mcp";

const registeredTools = new Set(["search_docs", "run_query"]);

const span = startMcpMessageTelemetry(request, jsonRpcMessage, {
  route: "mcp",
  authOutcome: "anonymous",
  registeredTools,
});

span.recordResult({ content: [{ type: "text", text: "ok" }] });
```

Synthetic traffic (canary probes) is detected with `isSyntheticRequest` from the `crafter-rsi-probe/<version>` user agent or an `x-crafter-synthetic` header. `syntheticPolicy` controls what happens to its spans: `"drop"` (default) returns a no-op handle that emits zero spans, `"tag"` keeps the span and sets `vercel.rpc.client.name = "synthetic"`. It only affects analytics and never bypasses rate limits.

```ts
import { isSyntheticRequest, startMcpMessageTelemetry } from "@crafter/telemetry/mcp";

if (isSyntheticRequest(request)) return; // skip probe traffic early if you prefer

startMcpMessageTelemetry(request, jsonRpcMessage, {
  route: "mcp",
  registeredTools,
  syntheticPolicy: "tag",
});

// Attach structured server-side friction (parameter names only, never values).
span.recordResult({ isError: true }, { "amigable.error.param": "by" });
span.recordJsonRpcError(-32602, undefined, { "amigable.error.param": "entity" });
```

### Feedback Relay (`@crafter/telemetry/feedback`)

```ts
import {
  createFeedbackRelay,
  parseFeedbackSubmission,
  submitFeedbackHttp,
} from "@crafter/telemetry/feedback";

const relay = createFeedbackRelay({
  rsiUrl: "https://rsi.crafter.run/api/ingest/feedback",
  signingKey: process.env.RSI_FEEDBACK_HMAC_KEY ?? "",
  app: "amigable",
  repo: "crafter-research/amigable",
  registeredTools: toolNames,
});

const result = await relay({ payload: body, ip: clientIp });
// -> { ok: true, id: "fb_...", dedupeKey: "..." } | { ok: false, status, error }

// CLI / stdio path: public, unauthenticated, PII-redacted, opt-out aware.
await submitFeedbackHttp({
  endpoint: "https://amigable.crafter.ing/api/feedback",
  payload: body,
});
```

`parseFeedbackSubmission` validates `crafter.feedback/v1` and returns `{ ok: true, value } | { ok: false, error }`. It strips server-owned `app`/`repo`, checks `tool` against `registeredTools`, and sanitizes `queryContext` (max 20 keys, 11-digit RUCs kept under `entity`, `cursor` replaced with `<cursor:len>`, everything else redacted). `taskOutcome` (`blocked`, `worked_around`, `friction`) is optional and independent from `impact`: omit it when the run never reported an outcome, and each reported value keeps its own dedupe key while legacy payloads keep the keys they already had. `redactFeedbackPii` removes emails, phones, 8-digit DNIs, bearer/`sk_`/`ghp_`/`re_` tokens, local paths, and non-allowlisted URLs. Payloads are signed with `signFeedbackPayload` / `verifyFeedbackSignature` (`sha256=<hex>` over `${timestampSec}.${rawBody}`, 300s skew), and `createFeedbackRelay` hashes each IP per UTC day with HMAC-SHA256 before POSTing. Everything is pure TS: no `node:crypto`, so the relay also runs on Edge and Workers.

### AI SDK (`@crafter/telemetry/ai`)

```ts
import { crafterAiTelemetry } from "@crafter/telemetry/ai";
import { generateText } from "ai";

await generateText({
  model,
  prompt: "Summarize release notes",
  experimental_telemetry: crafterAiTelemetry("release.summarize", {
    app: "my-app",
    release: process.env.VERCEL_GIT_COMMIT_SHA,
  }),
});
```

### Astro Middleware (`src/middleware.ts`)

```ts
import { createAstroTelemetryMiddleware } from "@crafter/telemetry/astro";

export const onRequest = createAstroTelemetryMiddleware({
  app: "my-site",
  repo: "crafter-station/my-site",
  ingestUrl: import.meta.env.CRAFTER_INGEST_URL,
  ingestToken: import.meta.env.CRAFTER_INGEST_TOKEN,
});
```

### Browser / Expo / CLI Client (`@crafter/telemetry/client`)

```ts
import { createTelemetryClient } from "@crafter/telemetry/client";

const telemetry = createTelemetryClient({
  app: "my-cli",
  release: "1.0.0",
  platform: "cli",
  endpoint: "https://ingest.crafter.ing/v1/events",
});

await fetch("https://api.crafter.ing/v1/items", {
  headers: telemetry.traceHeaders(),
});

await telemetry.track("cli.command.completed", { command: "sync" });
```

### Core Primitives (`@crafter/telemetry/core`)

```ts
import {
  classifyTrafficSource,
  computeErrorFingerprint,
  createCrafterLogger,
  hashDailyIp,
  normalizeRoute,
  redactRecord,
  redactUrl,
} from "@crafter/telemetry/core";

const logger = createCrafterLogger({
  app: "my-api",
  repo: "crafter-station/my-api",
  platform: "api",
  ingestUrl: process.env.CRAFTER_INGEST_URL,
  ingestToken: process.env.CRAFTER_INGEST_TOKEN,
});

logger.info("request.completed", {
  route: normalizeRoute("/users/550e8400-e29b-41d4-a716-446655440000/posts/42"),
  trafficSource: classifyTrafficSource(request.headers),
});
```

### Swift (`swift/CrafterTelemetry.swift`)

Copy `swift/CrafterTelemetry.swift` into your iOS, watchOS, or macOS target:

```swift
let telemetry = CrafterTelemetry(
    config: CrafterTelemetryConfig(
        app: "my-ios-app",
        release: "1.0.0",
        platform: .swiftIOS,
        endpoint: URL(string: "https://ingest.crafter.ing/v1/events")!
    )
)

var request = URLRequest(url: URL(string: "https://api.crafter.ing/v1/feed")!)
telemetry.injectHeaders(into: &request)
```

## Environment Variables

- `CRAFTER_OTLP_TRACES_URL` / `OTLP_TRACES_URL`: Optional OTLP/HTTP JSON endpoint attached to `@vercel/otel` alongside `"auto"` span processing.
- `CRAFTER_TELEMETRY=0`: Disables client telemetry emission in `@crafter/telemetry/client` and `CrafterTelemetry.swift`.
- `AMIGABLE_FEEDBACK=0`, `CRAFTER_FEEDBACK=0`, `DO_NOT_TRACK=1`: Disables `submitFeedbackHttp` and client-side feedback relays.

## License

Apache-2.0. Copyright 2026 Crafter Station.
