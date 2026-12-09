import { describe, expect, it, beforeEach } from "vitest";
import { apiCall, resetDatabase } from "./helpers.js";
import { env } from "cloudflare:test";

beforeEach(() => resetDatabase());

describe("POST /api/v1/setup with a supplied api_key", () => {
  it("creates the key with the given token, idempotently, and it works after setup completes", async () => {
    const boot = env.BOOTSTRAP_TOKEN as string;
    const token = `flareid_sk_${"a1".repeat(20)}`;
    const body = { domain: "example.com", admin: { username: "admin", password: "test-admin-password-1" }, api_key: { name: "terraform", token }, complete: true };
    expect((await apiCall("/api/v1/setup", { token: boot, body })).status).toBe(200);
    expect((await apiCall("/api/v1/status", { token, method: "GET" })).status).toBe(200);
    const again = await apiCall("/api/v1/setup", { token, body: { api_key: { name: "terraform", token } } });
    expect(again.status).toBe(200);
    expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM api_keys WHERE name = 'terraform'").first<{ n: number }>())!.n).toBe(1);
  });

  it("refuses a badly shaped token", async () => {
    const res = await apiCall("/api/v1/setup", { token: env.BOOTSTRAP_TOKEN as string, body: { api_key: { name: "x", token: "short" } } });
    expect(res.status).toBe(400);
  });
});
