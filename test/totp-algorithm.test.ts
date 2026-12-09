import { describe, expect, it } from "vitest";
import { buildOtpAuthUri, matchTotpCounter } from "../src/lib/totp.js";

// Authenticator apps (Google Authenticator, Microsoft Authenticator, Authy,
// 1Password) all do HMAC-SHA1 / 6 digits / 30 s; many silently ignore an
// algorithm=SHA256 parameter and then produce codes that never match.
describe("TOTP is the SHA-1 profile every authenticator supports", () => {
  // RFC 6238 Appendix B, SHA-1 seed "12345678901234567890".
  const SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

  it("matches the RFC 6238 SHA-1 test vectors", async () => {
    expect(await matchTotpCounter(SECRET, "287082", 59_000)).toBe(1);
    expect(await matchTotpCounter(SECRET, "081804", 1_111_111_109_000)).toBe(Math.floor(1_111_111_109 / 30));
    expect(await matchTotpCounter(SECRET, "005924", 1_234_567_890_000)).toBe(Math.floor(1_234_567_890 / 30));
  });

  it("the enrolment link says SHA1, 6 digits, 30 seconds", () => {
    const url = new URL(buildOtpAuthUri({ secret: SECRET, upn: "ada@example.com", issuer: "FlareID" }));
    expect(url.searchParams.get("algorithm")).toBe("SHA1");
    expect(url.searchParams.get("digits")).toBe("6");
    expect(url.searchParams.get("period")).toBe("30");
  });
});
