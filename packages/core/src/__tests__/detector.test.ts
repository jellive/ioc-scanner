import { describe, it, expect } from "vitest";
import { detectIOCType } from "../detector.js";

describe("detectIOCType", () => {
  it("detects IPv4", () => {
    expect(detectIOCType("1.2.3.4")).toBe("ipv4");
    expect(detectIOCType("192.168.0.1")).toBe("ipv4");
    expect(detectIOCType("255.255.255.255")).toBe("ipv4");
  });

  it("detects IPv6", () => {
    expect(detectIOCType("2001:0db8:85a3:0000:0000:8a2e:0370:7334")).toBe(
      "ipv6",
    );
  });

  it("detects domain", () => {
    expect(detectIOCType("example.com")).toBe("domain");
    expect(detectIOCType("sub.example.co.uk")).toBe("domain");
    expect(detectIOCType("malware-host.net")).toBe("domain");
  });

  it("detects URL (takes priority over domain)", () => {
    expect(detectIOCType("http://example.com/path")).toBe("url");
    expect(detectIOCType("https://evil.org/malware.exe")).toBe("url");
  });

  it("detects MD5", () => {
    expect(detectIOCType("d41d8cd98f00b204e9800998ecf8427e")).toBe("md5");
  });

  it("detects SHA1", () => {
    expect(detectIOCType("da39a3ee5e6b4b0d3255bfef95601890afd80709")).toBe(
      "sha1",
    );
  });

  it("detects SHA256", () => {
    expect(
      detectIOCType(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      ),
    ).toBe("sha256");
  });

  it("detects email", () => {
    expect(detectIOCType("attacker@evil.com")).toBe("email");
    expect(detectIOCType("user.name+tag@domain.org")).toBe("email");
  });

  it("detects CVE", () => {
    expect(detectIOCType("CVE-2021-44228")).toBe("cve");
    expect(detectIOCType("cve-2023-1234")).toBe("cve");
  });

  it("returns null for unrecognized input", () => {
    expect(detectIOCType("not-an-ioc")).toBeNull();
    expect(detectIOCType("")).toBeNull();
    expect(detectIOCType("hello world")).toBeNull();
  });

  it("trims whitespace before matching", () => {
    expect(detectIOCType("  1.2.3.4  ")).toBe("ipv4");
    expect(detectIOCType("  CVE-2021-44228  ")).toBe("cve");
  });
});
