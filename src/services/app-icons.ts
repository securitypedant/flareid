import type { Env } from "../env.js";
import { insertLogoAsset } from "../lib/brands.js";
import { trackRow, withChanges } from "../lib/audit-diff.js";
import { decodeImage, validateLogo } from "./branding.js";
import { validFrontchannelUri } from "./clients.js";
import { audit, ServiceError, type ServiceCtx } from "./context.js";

/**
 * Setting an application's icon (lib/app-icons.ts shows it). An uploaded one
 * is stored as a logo asset and its address goes in `logo_uri` like any
 * other; an asset no app refers to any more is swept hourly (cleanup.ts).
 */

async function storeIcon(env: Env, bytes: Uint8Array): Promise<string> {
  const { url } = await insertLogoAsset(env, bytes, validateLogo(bytes));
  return `${env.ISSUER_URL}${url}`;
}

/** The icon address an app form asks for: a chosen image (stored here), the typed address, or "" for none. */
export async function postedIcon(env: Env, body: Record<string, unknown>, current: string | null = null): Promise<string> {
  const data = typeof body.icon_data === "string" ? body.icon_data : "";
  if (data) return await storeIcon(env, decodeImage(data));
  const typed = String(body.logo_uri ?? "").trim();
  // Left as it was: kept even where it would not be accepted today (an http issuer in development).
  if (!typed || typed === current) return typed;
  const uri = validFrontchannelUri(typed);
  if (!uri) throw new ServiceError(400, "The icon address must be an https URL.");
  return uri;
}

const APPS = {
  oidc: { table: "oauth_clients", event: "oidc_client.updated" },
  saml: { table: "saml_service_providers", event: "saml_sp.updated" },
} as const;

/** Uploads an app's icon, or removes it (null). Returns its address. */
export async function setAppIcon(ctx: ServiceCtx, kind: keyof typeof APPS, app: { id: number; name: string }, bytes: Uint8Array | null): Promise<string | null> {
  const { table, event } = APPS[kind];
  const uri = bytes ? await storeIcon(ctx.env, bytes) : null;
  const changed = await trackRow(ctx.env, table, app.id);
  await ctx.env.DB.prepare(`UPDATE ${table} SET logo_uri = ? WHERE id = ?`).bind(uri, app.id).run();
  await audit(ctx, event, app.name, withChanges({ fields: "icon" }, await changed()));
  return uri;
}
