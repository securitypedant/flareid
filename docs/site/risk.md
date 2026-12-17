# Risk engine

FlareID rates each person's risk as **Low**, **Medium** or **High** from what it sees: failed sign-ins, where a sign-in comes from, Cloudflare's own risk level, reports and more. The level decides what the person can do in FlareID. It also puts them in a built-in group and on a Cloudflare list, so Access and Gateway policies can act on it too.

Set it up under **Security → Risk engine**.

## How a level is worked out

- **Signals add points.** Each signal adds its points to the person's score when it fires.
- **Points fade.** They halve every **half-life** (24 hours by default), so risk drops once the behaviour stops.
- **Sticky signals don't fade.** Their points stay until the signal is resolved. Signals suggesting the password is known are sticky by default, and a password change resolves them.
- **Floors.** A signal can set a level the person stays at while it's live, whatever the points say. For example, a "This wasn't me" report keeps someone at least High.
- **Thresholds turn the score into a level:**
  - **Low** from 1 point: a single data point, such as one burst of failed passwords or one new country.
  - **Medium** from 40: several data points.
  - **High** from 70.
- **High is held.** Once someone reaches High, they stay High until an administrator clears it or they fix the cause, so waiting out the decay doesn't work. You can turn this off.

## Signals

| Signal | Source | Default |
|---|---|---|
| Failed passwords: 5 in 15 minutes, or 20 in 7 days | FlareID | 15 points |
| Failed second factor: right password, then 3 wrong codes | FlareID | 35, sticky |
| Success soon after failed passwords | FlareID | 25, sticky |
| Signing in from an IP that failed against 5 or more accounts (password spraying) | FlareID | 25 |
| New country (not seen in 90 days) | Sign-in request | 10 |
| Impossible travel (faster than 900 km/h between sign-ins) | Sign-in request | 40 |
| Tor | Sign-in request | 30 |
| Hosting network (cloud and hosting ASNs; the list is editable) | Sign-in request | 15 |
| New device (a browser not seen in 90 days) | Sign-in request | 5 |
| Breached password, checked at sign-in with Have I Been Pwned | FlareID | 40, sticky |
| "This wasn't me" report | FlareID | 30, sticky, at least High |
| Security signal from a Shared Signals transmitter | FlareID | 40, sticky, at least Medium |
| Cloudflare Zero Trust risk level | Cloudflare | Mapped to a floor (High means at least High) |

Every signal can be switched off and has its own settings. The Cloudflare level needs the [Cloudflare One](cloudflare-one.md) connection. FlareID reads it at sign-in and every hour.

## What each level can do

| | Low | Medium | High |
|---|---|---|---|
| Sign in | Allowed | Second factor every time | Blocked |
| Sign out everywhere on reaching the level | No | No | Yes |
| Request group or app access | Yes | No | No |
| Admin console | Allowed | Confirm it's you every visit | Blocked |
| Personal tokens and AI assistants (MCP) | Yes | Yes | No |

These are the defaults, and all of them can be changed. Through MCP, an administrator whose level doesn't allow the console gets only their own-account tools.

## Tuning safely

- **Preview** shows how many people each level would hold under your edited settings, compared with now, and who would move. Nothing is saved.
- **Scenario tester** takes a pattern, such as "failed passwords an hour ago, then success from a new country", and shows the score, the level and how it fades over two days, using the settings on the page.

## People and history

- **People at risk** lists everyone rated Low or above, with the main reason.
- On a person's page, the **Risk** card shows their level, score and reasons, and a history of every signal and level change: who, why and when.
- Administrators with security permissions can **set risk by hand**, with a reason and an optional expiry:
  - **At least a level**: signals can still raise it.
  - **Exactly a level** (a pin): the engine is ignored, for example for a test account, or to hold someone at High during an investigation.
- **Clear risk** resolves every signal and releases a held High. It also needs a reason.
- **Nobody can change their own risk.** Everything is in the audit log.

## Groups and Cloudflare lists

- **Groups:** levels fill the built-in groups **User Risk: High**, **User Risk: Medium** and **User Risk: Low**. Membership follows the engine and can't be edited by hand. The groups appear in the `groups` claim and in SCIM, so Access policies can use them.
- **Cloudflare lists:** with Cloudflare One connected, turn on the **FlareID high risk users**, **medium risk users** and **low risk users** lists under List sync. They update whenever someone's level changes.

## If every Super Admin is locked out

Saving settings that would block every Super Admin needs a confirmation.

If it happens anyway, the Cloudflare account owner recovers access with the break-glass reset. The call is `POST /api/v1/recovery/admin-reset`, made with the `BOOTSTRAP_TOKEN` Worker secret, which only someone with the Cloudflare account can set or rotate. It clears that administrator's risk and gives an hour's grace, during which no level blocks them; change the length with `risk_grace_minutes`.

## API

| | |
|---|---|
| Settings | `GET` and `PUT /api/v1/security/risk` |
| Preview and scenario tester | `POST /api/v1/security/risk/preview`, `/simulate` |
| People at risk | `GET /api/v1/security/risk/users` |
| A person's risk | `GET`, `PUT` and `DELETE /api/v1/users/{username}/risk`; `GET .../risk/history`; `POST .../risk/clear` |
