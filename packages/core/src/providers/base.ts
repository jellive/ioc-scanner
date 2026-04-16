import type { IOCType } from "../detector.js";

export interface ProviderResult {
  provider: string;
  found: boolean;
  malicious: boolean;
  score: number; // 0–100
  details: Record<string, unknown>;
  error?: string;
}

export interface BaseProvider {
  name: string;
  supportedTypes: IOCType[];
  scan(value: string, type: IOCType): Promise<ProviderResult>;
}

export function makeErrorResult(
  provider: string,
  error: unknown,
): ProviderResult {
  return {
    provider,
    found: false,
    malicious: false,
    score: 0,
    details: {},
    error: String(error),
  };
}
