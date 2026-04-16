import { describe, it, expect } from "vitest";
import { aggregateResults } from "../aggregator.js";
import type { ProviderResult } from "../providers/base.js";

const makeResult = (
  provider: string,
  score: number,
  error?: string,
): ProviderResult => ({
  provider,
  found: score > 0,
  malicious: score >= 50,
  score,
  details: {},
  error,
});

describe("aggregateResults", () => {
  it("returns clean for all-zero scores", () => {
    const r = aggregateResults([
      makeResult("VirusTotal", 0),
      makeResult("AbuseIPDB", 0),
    ]);
    expect(r.verdict).toBe("clean");
    expect(r.score).toBe(0);
  });

  it("returns malicious when weighted score >= 70", () => {
    const r = aggregateResults([
      makeResult("VirusTotal", 100),
      makeResult("AbuseIPDB", 100),
    ]);
    expect(r.verdict).toBe("malicious");
    expect(r.score).toBe(100);
  });

  it("returns suspicious when weighted score 40-69", () => {
    const r = aggregateResults([
      makeResult("VirusTotal", 50),
      makeResult("AbuseIPDB", 40),
    ]);
    expect(r.verdict).toBe("suspicious");
  });

  it("ignores errored providers in score calculation", () => {
    const r = aggregateResults([
      makeResult("VirusTotal", 0, "API error"),
      makeResult("AbuseIPDB", 100),
    ]);
    // Only AbuseIPDB weight (0.20) counts → score = 100
    expect(r.score).toBe(100);
  });

  it("returns score 0 when all providers errored", () => {
    const r = aggregateResults([
      makeResult("VirusTotal", 0, "error"),
      makeResult("AbuseIPDB", 0, "error"),
    ]);
    expect(r.score).toBe(0);
    expect(r.verdict).toBe("clean");
  });
});
