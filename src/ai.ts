export type AiTelemetryAttributeValue = string | number | boolean;

export interface CrafterAiTelemetryOptions {
  app?: string;
  release?: string;
  recordInputs?: boolean;
  recordOutputs?: boolean;
  metadata?: Record<string, AiTelemetryAttributeValue>;
}

export interface CrafterAiTelemetryConfig {
  isEnabled: true;
  functionId: string;
  recordInputs: boolean;
  recordOutputs: boolean;
  metadata?: Record<string, AiTelemetryAttributeValue>;
}

export function crafterAiTelemetry(
  functionId: string,
  opts: CrafterAiTelemetryOptions = {},
): CrafterAiTelemetryConfig {
  const metadata: Record<string, AiTelemetryAttributeValue> = {};
  if (opts.app) {
    metadata["crafter.app"] = opts.app;
  }
  if (opts.release) {
    metadata["crafter.release"] = opts.release;
  }
  if (opts.metadata) {
    for (const [key, value] of Object.entries(opts.metadata)) {
      metadata[key] = value;
    }
  }

  return {
    isEnabled: true,
    functionId,
    recordInputs: opts.recordInputs ?? false,
    recordOutputs: opts.recordOutputs ?? false,
    ...(Object.keys(metadata).length > 0 ? { metadata } : {}),
  };
}
