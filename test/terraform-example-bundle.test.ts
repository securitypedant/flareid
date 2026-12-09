import { env } from "cloudflare:test";
import { beforeEach, describe, expect, it } from "vitest";
import { apiCall, bootstrapInstance, resetDatabase } from "./helpers.js";
import bundle from "../examples/terraform-access/directory.example.json";

beforeEach(() => resetDatabase());

describe("examples/terraform-access/directory.example.json", () => {
  it("imports cleanly: every person, group and manager lands", async () => {
    const { apiKey } = await bootstrapInstance();
    const res = await apiCall("/api/v1/directory/import", { token: apiKey, body: { ...bundle, users: bundle.users.map((u) => ({ ...u, password: "Demo-Sample-Password-1" })) } });
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(res.body.managers_unresolved ?? []).toEqual([]);
    const n = (sql: string) => env.DB.prepare(sql).first<{ n: number }>().then((r) => r!.n);
    expect(await n("SELECT COUNT(*) AS n FROM users WHERE upn LIKE '%@example.com' AND username != 'admin'")).toBe(16);
    expect(await n("SELECT COUNT(*) AS n FROM users WHERE manager_external_id IS NOT NULL")).toBe(15);
    const eng = await apiCall("/api/v1/users/morgan.lee", { token: apiKey, method: "GET" });
    expect(eng.body.groups).toEqual(expect.arrayContaining(["Engineering", "All Employees"]));
    const contractor = await apiCall("/api/v1/users/emerson.fox", { token: apiKey, method: "GET" });
    expect(contractor.body.groups).not.toContain("All Employees");
  });
});
