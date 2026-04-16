import type { IOCType } from "../detector.js";
import type { BaseProvider, ProviderResult } from "./base.js";
import { makeErrorResult } from "./base.js";

const SHODAN_BASE = "https://api.shodan.io";

export class ShodanProvider implements BaseProvider {
  name = "Shodan";
  supportedTypes: IOCType[] = ["ipv4"];

  constructor(private apiKey: string) {}

  async scan(value: string, _type: IOCType): Promise<ProviderResult> {
    try {
      const res = await fetch(
        `${SHODAN_BASE}/shodan/host/${encodeURIComponent(value)}?key=${this.apiKey}`,
      );
      if (!res.ok) {
        return makeErrorResult(
          this.name,
          `HTTP ${res.status}: ${res.statusText}`,
        );
      }
      const data = (await res.json()) as {
        vulns?: string[];
        tags?: string[];
        ports?: number[];
      };
      const vulnCount = data.vulns ? Object.keys(data.vulns).length : 0;
      const score = Math.min(100, vulnCount * 15);
      return {
        provider: this.name,
        found: true,
        malicious: vulnCount > 0,
        score,
        details: {
          vulns: data.vulns ?? [],
          tags: data.tags ?? [],
          ports: data.ports ?? [],
        },
      };
    } catch (error) {
      return makeErrorResult(this.name, error);
    }
  }
}
