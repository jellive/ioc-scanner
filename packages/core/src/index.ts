export { detectIOCType, type IOCType } from "./detector.js";
export { aggregateResults, type AggregatedResult } from "./aggregator.js";
export {
  scan,
  scanBulk,
  type ScanOptions,
  type ScanResult,
} from "./scanner.js";
export type { BaseProvider, ProviderResult } from "./providers/base.js";
export { VirusTotalProvider } from "./providers/virustotal.js";
export { ShodanProvider } from "./providers/shodan.js";
export { AbuseIPDBProvider } from "./providers/abuseipdb.js";
export { OTXProvider } from "./providers/otx.js";
export { URLScanProvider } from "./providers/urlscan.js";
export { ThreatFoxProvider } from "./providers/threatfox.js";
