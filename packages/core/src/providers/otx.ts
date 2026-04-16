import type { IOCType } from "../detector.js";
import type { BaseProvider, ProviderResult } from "./base.js";
import { makeErrorResult } from "./base.js";

const OTX_BASE = "https://otx.alienvault.com/api/v1";

const OTX_SECTION: Partial<Record<IOCType, string>> = {
  ipv4: "IPv4",
  ipv6: "IPv6",
  domain: "domain",
  url: "url",
  md5: "file",
  sha1: "file",
  sha256: "file",
};

export class OTXProvider implements BaseProvider {
  name = "OTX";
  supportedTypes: IOCType[] = [
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "md5",
    "sha1",
    "sha256",
  ];

  constructor(private apiKey: string) {}

  async scan(value: string, type: IOCType): Promise<ProviderResult> {
    const section = OTX_SECTION[type];
    if (!section) {
      return makeErrorResult(this.name, `Unsupported type: ${type}`);
    }
    try {
      const res = await fetch(
        `${OTX_BASE}/indicators/${section}/${encodeURIComponent(value)}/general`,
        { headers: { "X-OTX-API-KEY": this.apiKey } },
      );
      if (!res.ok) {
        return makeErrorResult(
          this.name,
          `HTTP ${res.status}: ${res.statusText}`,
        );
      }
      const data = (await res.json()) as {
        pulse_info?: { count?: number };
        validation?: unknown[];
      };
      const pulseCount = data.pulse_info?.count ?? 0;
      const score = Math.min(100, pulseCount * 10);
      return {
        provider: this.name,
        found: pulseCount > 0,
        malicious: pulseCount > 0,
        score,
        details: { pulseCount },
      };
    } catch (error) {
      return makeErrorResult(this.name, error);
    }
  }
}
