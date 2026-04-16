import type { IOCType } from "../detector.js";
import type { BaseProvider, ProviderResult } from "./base.js";
import { makeErrorResult } from "./base.js";

const URLSCAN_BASE = "https://urlscan.io/api/v1";

export class URLScanProvider implements BaseProvider {
  name = "URLScan";
  supportedTypes: IOCType[] = ["url", "domain"];

  constructor(private apiKey: string) {}

  async scan(value: string, _type: IOCType): Promise<ProviderResult> {
    try {
      // Search existing results first (no new scan submission)
      const res = await fetch(
        `${URLSCAN_BASE}/search/?q=${encodeURIComponent(value)}&size=5`,
        { headers: { "API-Key": this.apiKey } },
      );
      if (!res.ok) {
        return makeErrorResult(
          this.name,
          `HTTP ${res.status}: ${res.statusText}`,
        );
      }
      const data = (await res.json()) as {
        total?: number;
        results?: Array<{
          verdicts?: { overall?: { malicious?: boolean; score?: number } };
        }>;
      };
      const total = data.total ?? 0;
      const results = data.results ?? [];
      const maliciousCount = results.filter(
        (r) => r.verdicts?.overall?.malicious,
      ).length;
      const avgScore =
        results.length > 0
          ? Math.round(
              results.reduce(
                (sum, r) => sum + (r.verdicts?.overall?.score ?? 0),
                0,
              ) / results.length,
            )
          : 0;
      return {
        provider: this.name,
        found: total > 0,
        malicious: maliciousCount > 0,
        score: Math.min(100, avgScore),
        details: { total, maliciousCount },
      };
    } catch (error) {
      return makeErrorResult(this.name, error);
    }
  }
}
