import type { IOCType } from "../detector.js";
import type { BaseProvider, ProviderResult } from "./base.js";
import { makeErrorResult } from "./base.js";

const THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/";

export class ThreatFoxProvider implements BaseProvider {
  name = "ThreatFox";
  supportedTypes: IOCType[] = [
    "ipv4",
    "domain",
    "url",
    "md5",
    "sha1",
    "sha256",
  ];

  // ThreatFox is a free API — no key required, but optional
  constructor(private apiKey?: string) {}

  async scan(value: string, _type: IOCType): Promise<ProviderResult> {
    try {
      const body: Record<string, unknown> = {
        query: "search_ioc",
        search_term: value,
      };
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
      };
      if (this.apiKey) headers["Auth-Key"] = this.apiKey;

      const res = await fetch(THREATFOX_API, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
      });
      if (!res.ok) {
        return makeErrorResult(
          this.name,
          `HTTP ${res.status}: ${res.statusText}`,
        );
      }
      const data = (await res.json()) as {
        query_status?: string;
        data?: Array<{ confidence_level?: number; malware_printable?: string }>;
      };
      const iocs = data.data ?? [];
      const found = data.query_status === "ok" && iocs.length > 0;
      const maxConfidence = found
        ? Math.max(...iocs.map((i) => i.confidence_level ?? 0))
        : 0;
      return {
        provider: this.name,
        found,
        malicious: found,
        score: maxConfidence,
        details: {
          count: iocs.length,
          malwares: iocs.map((i) => i.malware_printable).filter(Boolean),
        },
      };
    } catch (error) {
      return makeErrorResult(this.name, error);
    }
  }
}
