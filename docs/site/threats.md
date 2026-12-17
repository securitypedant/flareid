# Threats

**Security → Threats** finds source IP addresses that look hostile in the audit log, such as LDAP scanners, password spraying or API key guessing, and blocks them. Blocks are pushed to Cloudflare and enforced by FlareID's LDAP listener.

## Suspect IPs

FlareID checks the audit log against these rules. Every rule can be switched off and its threshold changed.

| Rule | Matches an IP with | Default |
|---|---|---|
| LDAP probing | Failed LDAP binds and no successful bind | 10 in 60 minutes |
| Password spraying | Failed sign-ins or binds against many different accounts | 5 accounts in 60 minutes |
| Failure burst | Failures of any kind and no success | 30 in 60 minutes |
| API key guessing | Requests with invalid API keys | 10 in 60 minutes |

Each suspect shows why it matched, how many failures it caused, how many accounts it tried, and which services it hit. An IP marked **Shared** also had a successful sign-in in the window: it's probably an office or a mobile network, and blocking it would block real people too.

## Investigating an IP

Click any IP, on the Threats page or in an entry on the [Log](monitoring.md#audit-log), to open its page:

- **What FlareID saw** in the last 30 days: failures and successes by service, the accounts it tried, and who signed in from it.
- **Reverse DNS**, with whether the name resolves back to the address. Anyone can publish a reverse DNS name, so only a forward-confirmed one means much.
- **Whois** through RDAP: the network, its range, owner, country and abuse contact.
- **Cloudflare**, when [Cloudflare One](cloudflare-one.md) is connected: the network (ASN), its type (for example a hosting provider), and whether Cloudflare's threat intelligence lists the IP.

Lookups are cached for a day.

## Blocking

- **Block** a suspect, an IP on its page, or any IP or range. Give a reason and an expiry; manual blocks are permanent by default.
- **IPv6:** a single IPv6 address blocks its /64.
- **Refused:** your own address, and anything on the **allowlist** (offices, monitoring, partners).
- **Unblock** from the Blocked IPs list.
- **Auto-block** is off by default. Turn it on for a rule to block matching IPs every hour, for 24 hours by default. It never blocks an allowlisted or shared IP.
- Every block, unblock and auto-block is in the audit log.

## Enforcement

Choose how blocks apply:

| Setting | Web (sign-in, OIDC, SAML, SCIM, API) | LDAP |
|---|---|---|
| **Challenge on web** (default) | A Cloudflare WAF custom rule on FlareID's hostname gives blocked IPs a **Managed Challenge**, so a real person on a shared address can still get through | Refused by FlareID as the connection opens |
| **Block everywhere** | Blocked by Cloudflare **IP Access Rules** on the zone | Blocked by IP Access Rules too, once the Spectrum app has IP Access Rules switched on, and refused by FlareID |

- **Without a Cloudflare connection,** only LDAP is enforced.
- **WAF rule size:** in challenge mode the IPs are written into one WAF rule, whose expression has a size limit. It holds roughly 250 addresses, newest first, and the page says when some don't fit.
- **Spectrum:** Cloudflare's WAF doesn't apply to LDAP through Spectrum, and Spectrum only honours IP Access Rules that allow or block. That's why challenge mode refuses LDAP in FlareID. In block mode the page lists your Spectrum apps; **Turn on** switches IP Access Rules on, or you can do it in the dashboard (Spectrum → the app → Advanced options).
- **Changes push straight away.** **Push to Cloudflare now** retries, and the page shows the result of the last push.

The WAF rule is named "FlareID blocked IPs" and managed by FlareID: edits made to it in the Cloudflare dashboard are overwritten.

## Cloudflare permissions

Connect with Cloudflare asks for **Zone: Read** (to find FlareID's zone), **Zone WAF: Edit** (the custom rule), **Firewall Services: Edit** (IP Access Rules) and **Zone Settings: Edit** (switching IP Access Rules on for the Spectrum app). If you connected before v4.27.0, reconnect once.

## API

| | |
|---|---|
| Settings | `GET` and `PUT /api/v1/security/threats` |
| Suspects | `GET /api/v1/security/threats/suspects` |
| Blocks | `GET` and `POST /api/v1/security/blocked-ips`, `DELETE /api/v1/security/blocked-ips/{ip}` |
| Push to Cloudflare | `POST /api/v1/security/threats/sync` |
| Investigate an IP | `GET /api/v1/security/ips/{ip}` |
| Log by outcome or IP | `GET /api/v1/audit?outcome=failure&ip=203.0.113.7` |
