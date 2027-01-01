# SCIM provisioning

SCIM keeps other systems' user lists in step with FlareID. It works in two directions:

- **Outbound**: FlareID pushes users and groups to other systems, such as Cloudflare Access or a SaaS app.
- **Inbound**: an HR system or another identity provider pushes users and groups into FlareID.

## Outbound: push to an application

Outbound provisioning belongs to the application it feeds, under **Applications**.

**An app people sign in to (OIDC or SAML).** Open the app and go to its **Provisioning** tab.

1. In the app, turn on SCIM and copy its **SCIM endpoint** and **secret** (bearer token).
2. On the **Provisioning** tab, paste both, choose the sync scope, and select **Turn on provisioning**.
3. Select **Test connection**, then **Sync all now**.

Each app has one provisioning set-up. **Remove provisioning** on the same tab turns it off.

**A system that only receives users (no sign-in).** Go to **Applications → New SCIM app**, enter a name, the endpoint and the secret, and save. It appears in the Applications list with the protocol **SCIM**.

The Applications list has a **Provisioning** column showing which apps push over SCIM.

From then on, changes are pushed as they happen, whether they're made in the console, by import, over the API, or by inbound SCIM.

| In FlareID | On the target |
|---|---|
| A user is created or edited | Created or updated |
| A user is made inactive | Set inactive |
| A user is deleted | Deleted (retried until it succeeds) |
| Group membership changes, including dynamic groups | Membership updated |
| A group is renamed or deleted | Renamed or deleted |

## Sync scope

Under **Sync scope**, push everyone, or only members of specific groups. Users and groups that fall out of scope are removed from the target. Start with specific groups if your directory has test accounts.

## Sync tuning

Some SCIM servers, including Cloudflare Access, reject large or rapid requests. If syncs report errors, lower **Members per group request** and **Users per sync batch**, or raise **Pause between requests**. A large directory syncs over several runs; the hourly job carries on where the last one stopped.

The **Sync log** beside the Test and Sync buttons shows what happened in recent syncs.

## Log

The **Log** tab on the SCIM page lists SCIM activity in both directions: what each source wrote in, and syncs, tests and failures pushing out. Search it, or narrow it to **Client** or **Server**, or to one source. Click a row for its details.

## Inbound SCIM server

FlareID is also a SCIM 2.0 server at `https://<your hostname>/scim/v2`, so an HR system or another identity provider can provision into it. This is on the **Server** tab of **Integrations → SCIM**; that page covers inbound provisioning only.

### Sources

Each upstream system is a **source** with a name and its own token.

1. Under **Sources**, enter a name such as *Okta* or *Workday* and select **Add source**.
2. Copy the SCIM base URL and the token. The token is shown once.
3. In the other system, enter the base URL, and the token as the bearer token.

A source's token can create, change and remove users and groups. It can't change anyone who holds an admin role, or an admin role group; that needs an [API key](api.md#api-keys) with full access. **Rotate token** replaces a source's token; the old one stops working immediately. Removing a source ends its token and makes everything it owned local.

### What a source owns

A source owns what it writes:

- **Accounts.** The fields the source sends are read-only in FlareID, in the console, My account and the API. Fields it never sends stay editable. Passwords and second factors always belong to FlareID.
- **Active and inactive.** A source can deactivate an account. An administrator can still activate it, for a set time or with no end; that stands against the source's "inactive" until it ends, while the source's other updates keep arriving. See [account lifetime](users.md#account-lifetime).
- **Groups.** The name of a group a source pushes, and the members it placed, are read-only. You can add other people to the group, and remove the ones you added.

Filter the **Users** and **Groups** lists by source to see what each one owns.

### Detach

**Detach** on a person's or a group's page makes it local: everything is editable in FlareID, and the source's later creates, updates and deletes for it are refused with an error the source will show. **Attach again** hands it back.

### Sign-in policy for each source

Each source has its own **Sign-in policy** in the Sources table on the Server tab. Choose an [authentication policy](policies.md) there and it covers everyone that source provisions, now and later, so people from HR can be held to a second factor while another source is not. Each source's accounts are in a built-in group named **SCIM source: \<name\>**, which is what the policy is attached to. Where someone is also in other groups with policies, the policy highest in the order applies; the **Test** tab on Authentication policies shows which. Passwords and second factors always belong to FlareID, never to the source.

### Mapping and correlation

- **Inbound attribute mapping**: change how incoming SCIM fields map onto FlareID attributes. Each row is for one source or for **Any source**, and all rows show in one table; use **Show** to narrow it to one source. Where a source has its own row for a field, that row wins.
- **Correlation**: match an incoming user to an existing account (for example by employee number) instead of refusing a duplicate. Each source has its own match keys; a source with none uses the keys for **Any source**.

Changes that arrive over SCIM flow on to your outbound targets.
