import { env, createExecutionContext } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import worker from "../src/index.js";

describe("a deploy that skipped the migrations", () => {
  it("explains the missing migrations instead of failing opaquely", async () => {
    const failing = () => {
      throw new Error("D1_ERROR: no such table: idp_settings: SQLITE_ERROR");
    };
    const stmt = { bind: () => stmt, first: failing, all: failing, run: failing, raw: failing };
    const emptyDb = { prepare: () => stmt, batch: failing, exec: failing } as unknown as D1Database;
    const res = await worker.fetch(new Request("https://idp.example.com/login"), { ...env, DB: emptyDb, ISSUER_URL: "" } as typeof env, createExecutionContext());
    expect(res.status).toBe(503);
    expect(await res.text()).toContain("npm run deploy");
  });
});
