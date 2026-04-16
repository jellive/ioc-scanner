import type { IOCType } from "../detector.js";
import type { BaseProvider, ProviderResult } from "./base.js";
import { makeErrorResult } from "./base.js";

const ABUSE_BASE = "https://api.abuseipdb.com/api/v2";

export class AbuseIPDBProvider implements BaseProvider {
  name = "AbuseIPDB";
  supportedTypes: IOCType[] = ["ipv4", "ipv6"];

  constructor(private apiKey: string) {}

  async scan(value: string, _type: IOCType): Promise<ProviderResult> {
    try {
      const url = new URL(`${ABUSE_BASE}/check`);
      url.searchParams.set("ipAddress", value);
      url.searchParams.set("maxAgeInDays", "90");
      const res = await fetch(url.toString(), {
        headers: { Key: this.apiKey, Accept: "application/json" },
      });
      if (!res.ok) {
        return makeErrorResult(
          this.name,
          `HTTP ${res.status}: ${res.statusText}`,
        );
      }
      const json = (await res.json()) as {
        data?: {
          abuseConfidenceScore?: number;
          totalReports?: number;
          isWhitelisted?: boolean;
        };
      };
      const d = json.data ?? {};
      const score = d.abuseConfidenceScore ?? 0;
      return {
        provider: this.name,
        found: (d.totalReports ?? 0) > 0,
        malicious: score >= 50,
        score,
        details: {
          abuseConfidenceScore: score,
          totalReports: d.totalReports ?? 0,
          isWhitelisted: d.isWhitelisted ?? false,
        },
      };
    } catch (error) {
      return makeErrorResult(this.name, error);
    }
  }
}
