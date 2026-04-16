import type { IOCType } from "../detector.js";
import type { BaseProvider, ProviderResult } from "./base.js";
import { makeErrorResult } from "./base.js";

const VT_BASE = "https://www.virustotal.com/api/v3";

export class VirusTotalProvider implements BaseProvider {
  name = "VirusTotal";
  supportedTypes: IOCType[] = [
    "ipv4",
    "domain",
    "url",
    "md5",
    "sha1",
    "sha256",
  ];

  constructor(private apiKey: string) {}

  private getEndpoint(type: IOCType, value: string): string {
    switch (type) {
      case "ipv4":
        return `${VT_BASE}/ip_addresses/${encodeURIComponent(value)}`;
      case "domain":
        return `${VT_BASE}/domains/${encodeURIComponent(value)}`;
      case "url": {
        // VT expects base64url without padding
        const id = btoa(value)
          .replace(/\+/g, "-")
          .replace(/\//g, "_")
          .replace(/=+$/, "");
        return `${VT_BASE}/urls/${id}`;
      }
      case "md5":
      case "sha1":
      case "sha256":
        return `${VT_BASE}/files/${value}`;
      default:
        throw new Error(`Unsupported type: ${type}`);
    }
  }

  async scan(value: string, type: IOCType): Promise<ProviderResult> {
    try {
      const res = await fetch(this.getEndpoint(type, value), {
        headers: { "x-apikey": this.apiKey },
      });
      if (!res.ok) {
        return makeErrorResult(
          this.name,
          `HTTP ${res.status}: ${res.statusText}`,
        );
      }
      const data = (await res.json()) as {
        data?: {
          attributes?: { last_analysis_stats?: Record<string, number> };
        };
      };
      const stats = data.data?.attributes?.last_analysis_stats ?? {};
      const malicious = stats["malicious"] ?? 0;
      const total = Object.values(stats).reduce((a, b) => a + b, 0);
      const score = total > 0 ? Math.round((malicious / total) * 100) : 0;
      return {
        provider: this.name,
        found: total > 0,
        malicious: malicious > 0,
        score,
        details: stats,
      };
    } catch (error) {
      return makeErrorResult(this.name, error);
    }
  }
}
