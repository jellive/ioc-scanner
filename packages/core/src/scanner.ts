import { detectIOCType, type IOCType } from "./detector.js";
import { aggregateResults, type AggregatedResult } from "./aggregator.js";
import type { BaseProvider } from "./providers/base.js";

export interface ScanOptions {
  providers: BaseProvider[];
}

export interface ScanResult extends AggregatedResult {
  value: string;
  type: IOCType;
}

export async function scan(
  value: string,
  options: ScanOptions,
): Promise<ScanResult> {
  const type = detectIOCType(value);
  if (!type) throw new Error(`Cannot detect IOC type for: ${value}`);

  const applicable = options.providers.filter((p) =>
    p.supportedTypes.includes(type),
  );

  const results = await Promise.all(applicable.map((p) => p.scan(value, type)));

  return { value, type, ...aggregateResults(results) };
}

export async function scanBulk(
  values: string[],
  options: ScanOptions,
): Promise<ScanResult[]> {
  return Promise.all(values.map((v) => scan(v, options)));
}
