export type IOCType =
  | "ipv4"
  | "ipv6"
  | "domain"
  | "url"
  | "md5"
  | "sha1"
  | "sha256"
  | "email"
  | "cve";

const patterns: Record<IOCType, RegExp> = {
  ipv4: /^(\d{1,3}\.){3}\d{1,3}$/,
  ipv6: /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$/,
  domain: /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$/,
  url: /^https?:\/\/.+/,
  md5: /^[a-fA-F0-9]{32}$/,
  sha1: /^[a-fA-F0-9]{40}$/,
  sha256: /^[a-fA-F0-9]{64}$/,
  email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
  cve: /^CVE-\d{4}-\d{4,}$/i,
};

/**
 * Detects the IOC type of a given value.
 * Returns the first matching type, or null if unrecognized.
 * Order matters: url before domain, sha256 before sha1/md5, etc.
 */
export function detectIOCType(value: string): IOCType | null {
  const trimmed = value.trim();
  // Check in priority order to avoid ambiguity
  const priority: IOCType[] = [
    "cve",
    "url",
    "email",
    "ipv6",
    "ipv4",
    "sha256",
    "sha1",
    "md5",
    "domain",
  ];
  for (const type of priority) {
    if (patterns[type].test(trimmed)) return type;
  }
  return null;
}
