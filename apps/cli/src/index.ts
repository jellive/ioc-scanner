#!/usr/bin/env node
import { Command } from "commander";
import {
  detectIOCType,
  scan,
  scanBulk,
  VirusTotalProvider,
  ShodanProvider,
  AbuseIPDBProvider,
  OTXProvider,
  URLScanProvider,
  ThreatFoxProvider,
  type BaseProvider,
} from "@ioc-scanner/core";
import { readFileSync } from "node:fs";

function buildProviders(): BaseProvider[] {
  const providers: BaseProvider[] = [];

  if (process.env["VIRUSTOTAL_API_KEY"]) {
    providers.push(new VirusTotalProvider(process.env["VIRUSTOTAL_API_KEY"]));
  }
  if (process.env["SHODAN_API_KEY"]) {
    providers.push(new ShodanProvider(process.env["SHODAN_API_KEY"]));
  }
  if (process.env["ABUSEIPDB_API_KEY"]) {
    providers.push(new AbuseIPDBProvider(process.env["ABUSEIPDB_API_KEY"]));
  }
  if (process.env["OTX_API_KEY"]) {
    providers.push(new OTXProvider(process.env["OTX_API_KEY"]));
  }
  if (process.env["URLSCAN_API_KEY"]) {
    providers.push(new URLScanProvider(process.env["URLSCAN_API_KEY"]));
  }
  // ThreatFox is free — always include it
  providers.push(new ThreatFoxProvider(process.env["THREATFOX_API_KEY"]));

  return providers;
}

function verdictColor(verdict: string): string {
  if (verdict === "malicious") return `\x1b[31m${verdict}\x1b[0m`;
  if (verdict === "suspicious") return `\x1b[33m${verdict}\x1b[0m`;
  return `\x1b[32m${verdict}\x1b[0m`;
}

const program = new Command()
  .name("ioc-scanner")
  .description("Scan indicators of compromise against threat intel providers")
  .version("0.1.0");

program
  .command("scan <indicator>")
  .description("Scan a single IOC")
  .option("--json", "Output raw JSON")
  .action(async (indicator: string, opts: { json?: boolean }) => {
    const type = detectIOCType(indicator);
    if (!type) {
      console.error(`[error] Cannot detect IOC type for: ${indicator}`);
      process.exit(1);
    }

    const providers = buildProviders();
    if (providers.length === 0) {
      console.error(
        "[error] No providers configured. Set at least one API key env var.",
      );
      process.exit(1);
    }

    console.error(
      `Scanning ${type}: ${indicator} (${providers.length} providers)...`,
    );

    const result = await scan(indicator, { providers });

    if (opts.json) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }

    console.log(`\nIOC:     ${result.value}`);
    console.log(`Type:    ${result.type}`);
    console.log(`Score:   ${result.score}/100`);
    console.log(`Verdict: ${verdictColor(result.verdict)}`);
    console.log("\nProvider breakdown:");
    for (const p of result.providers) {
      const status = p.error
        ? `\x1b[90merror: ${p.error}\x1b[0m`
        : `score=${p.score} malicious=${p.malicious}`;
      console.log(`  ${p.provider.padEnd(12)} ${status}`);
    }
  });

program
  .command("bulk <file>")
  .description("Scan IOCs from a file (one per line)")
  .option("--json", "Output raw JSON")
  .action(async (file: string, opts: { json?: boolean }) => {
    const lines = readFileSync(file, "utf-8")
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#"));

    const providers = buildProviders();
    if (providers.length === 0) {
      console.error(
        "[error] No providers configured. Set at least one API key env var.",
      );
      process.exit(1);
    }

    console.error(`Scanning ${lines.length} IOCs...`);
    const results = await scanBulk(lines, { providers });

    if (opts.json) {
      console.log(JSON.stringify(results, null, 2));
      return;
    }

    for (const r of results) {
      console.log(
        `${r.value.padEnd(50)} ${r.type.padEnd(8)} score=${String(r.score).padStart(3)} verdict=${verdictColor(r.verdict)}`,
      );
    }
  });

program
  .command("detect <indicator>")
  .description("Detect the IOC type without scanning")
  .action((indicator: string) => {
    const type = detectIOCType(indicator);
    if (!type) {
      console.log(`Unknown IOC type: ${indicator}`);
      process.exit(1);
    }
    console.log(`${indicator} → ${type}`);
  });

program.parse();
