# ioc-scanner

A monorepo CLI tool for scanning Indicators of Compromise (IOCs) against multiple threat intelligence providers.

## Features

- Auto-detects IOC type: IPv4, IPv6, domain, URL, MD5, SHA1, SHA256, email, CVE
- Queries up to 6 providers in parallel: VirusTotal, Shodan, AbuseIPDB, OTX, URLScan, ThreatFox
- Weighted score aggregation → clean / suspicious / malicious verdict
- Bulk scan from file
- JSON output mode for scripting

## Setup

```bash
pnpm install
pnpm build
```

## API Keys

Set environment variables for each provider you want to use:

```bash
export VIRUSTOTAL_API_KEY=your_key
export SHODAN_API_KEY=your_key
export ABUSEIPDB_API_KEY=your_key
export OTX_API_KEY=your_key
export URLSCAN_API_KEY=your_key
# ThreatFox is free — no key needed, but optional:
export THREATFOX_API_KEY=your_key
```

## Usage

```bash
# Scan a single IOC
ioc-scanner scan 1.2.3.4
ioc-scanner scan malware.example.com
ioc-scanner scan CVE-2021-44228
ioc-scanner scan d41d8cd98f00b204e9800998ecf8427e

# JSON output
ioc-scanner scan 1.2.3.4 --json

# Bulk scan from file (one IOC per line, # for comments)
ioc-scanner bulk iocs.txt
ioc-scanner bulk iocs.txt --json

# Detect type only (no API calls)
ioc-scanner detect 1.2.3.4
```

## Score Weights

| Provider   | Weight |
| ---------- | ------ |
| VirusTotal | 30%    |
| AbuseIPDB  | 20%    |
| Shodan     | 15%    |
| OTX        | 15%    |
| URLScan    | 10%    |
| ThreatFox  | 10%    |

**Verdict thresholds**: score >= 70 → malicious, >= 40 → suspicious, < 40 → clean

## Development

```bash
pnpm test          # run all tests
pnpm build         # build all packages
```

## Project Structure

```
ioc-scanner/
  packages/
    core/          # IOC detection, providers, aggregation logic
  apps/
    cli/           # Commander-based CLI
```
