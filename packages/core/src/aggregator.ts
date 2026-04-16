import type { ProviderResult } from "./providers/base.js";

const WEIGHTS: Record<string, number> = {
  VirusTotal: 0.3,
  Shodan: 0.15,
  AbuseIPDB: 0.2,
  OTX: 0.15,
  URLScan: 0.1,
  ThreatFox: 0.1,
};

export interface AggregatedResult {
  score: number;
  verdict: "clean" | "suspicious" | "malicious";
  providers: ProviderResult[];
}

export function aggregateResults(results: ProviderResult[]): AggregatedResult {
  let totalWeight = 0;
  let weightedScore = 0;

  for (const r of results) {
    if (r.error) continue;
    const w = WEIGHTS[r.provider] ?? 0.1;
    weightedScore += r.score * w;
    totalWeight += w;
  }

  const score = totalWeight > 0 ? Math.round(weightedScore / totalWeight) : 0;
  const verdict =
    score >= 70 ? "malicious" : score >= 40 ? "suspicious" : "clean";

  return { score, verdict, providers: results };
}
