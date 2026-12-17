import type { Env } from "../env.js";
import { handleLdapConnection as serveConnection } from "./connection.js";
import { bareIp, isIpBlocked, noteRefusedConnection } from "../lib/threats.js";

/**
 * Inbound TCP entry point for the LDAP interface (LDAP.md). Spectrum
 * terminates TLS and forwards each connection's raw byte stream to the
 * Worker's `connect()` handler below.
 */
export async function handleLdapConnection(socket: Socket, env: Env, ctx: ExecutionContext): Promise<void> {
  const info = await socket.opened.catch(() => null);
  // Spectrum reports host:port. The port is dropped: per-IP rate limits and
  // the audit log need the address, and the port changes every connection.
  const remote = bareIp(info?.remoteAddress) ?? "unknown";
  console.log(JSON.stringify({ msg: "ldap:connect", remote, local: info?.localAddress ?? null }));
  // Blocked under Security > Threats: refused before a byte is read.
  if (remote !== "unknown" && (await isIpBlocked(env, remote).catch(() => false))) {
    noteRefusedConnection(env);
    socket.close();
    return;
  }
  try {
    await serveConnection(socket.readable, socket.writable, {
      env,
      ip: remote,
      waitUntil: (p) => ctx.waitUntil(p),
      log: (event, fields) => console.log(JSON.stringify({ msg: `ldap:${event}`, ...fields })),
    });
  } catch {
    // A client that vanishes mid-write turns up here; nothing to report.
  } finally {
    socket.close();
  }
}
