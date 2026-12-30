# Users

The **Users** page lists everyone in the directory. Each person has a UPN they sign in with, a status, profile attributes, and group memberships.

## Add a user

1. Go to **Users → + New user**.
2. Enter a first name, last name and UPN. The domain list comes from [Domains](domains.md). The **Display name** is the first and last name unless you enter something else.
3. Choose a [schema](schemas.md) if you use more than one, and fill in any attributes. Changing the schema keeps what you have typed.
4. Add them to static groups. Dynamic groups pick people up from their attributes automatically.
5. Select **Create user**. The **Activate user** page decides how they first sign in:
   - **Password**: keep the temporary password shown, set one of your own, or **Email an invitation instead** so they choose their own from a link. Needs [email](email.md).
   - **Active**: switch on to let them sign in now. New accounts are inactive until you do, here or from their page.
   - **User must change password at next sign-in** and **Require MFA**: see [Sign-in options](#sign-in-options).

To add many people at once, see [Importing users](importing.md).

## Bulk actions

On the **Users** list, tick several people to **Activate** or **Deactivate** them, require a password change at next sign-in, sign them out everywhere, or add them to a group. The selection survives paging and filtering. Anyone the action can't apply to is skipped and named in the result.

## Edit a user

Select a person to open their page. It has four tabs:

- **Identity**: name, sign-in name, email addresses, phone numbers, schema and attributes, and the raw record.
- **Groups**: the static groups they are assigned to, and the dynamic groups their attributes put them in.
- **Security**: password, sign-in options, second factors, risk, active sessions and connected apps.
- **Log**: their sign-in history, and every log entry about them or made by them. Both tables can be searched and paged.

Switching tabs keeps what you have typed. **Save**, **Cancel** and **Delete** stay at the bottom of the window, and leaving the page with unsaved changes asks whether to save, discard or stay.

From there you can:

- edit their name, display name and attributes
- add and remove email addresses, each with a type; one is the primary, which gets invitations and reset links (people can sign in and recover with any address on their account)
- add and remove phone numbers: pick the country, type the number, and give it a type
- change their static groups, and see the dynamic groups their attributes put them in
- switch them between **Active** and **Inactive**
- **Reset password** or **Send reset link**
- see each second factor (authenticator app, passkeys, email codes, SMS codes, security questions, backup codes) and **Reset** just one of them, or **Reset all**
- see their active sessions and connected apps, and **Sign out everywhere**
- view the **Raw record**: the user exactly as the API and SCIM see it

Fields marked *from* a source are owned by that upstream system over [SCIM](scim.md#inbound-scim-server) and can't be edited here.

## Sign-in options

Under **Security** on a person's page:

| Option | Effect |
|---|---|
| **User must change password at next sign-in** | They are asked for a new password as soon as they next sign in, before anything else. Clears itself once they change it. |
| **User cannot reset password** | The **Forgot password** link sends them nothing. An administrator can still reset the password or send a reset link. |
| **Password never expires** | Exempts them from the [maximum password age](security.md#passwords). |
| **Require MFA** | A second factor is required whatever their [authentication policy](policies.md) says. When a policy already requires one, the option is ticked and can't be changed here. |

## Account lifetime

An account can be active with no end time, or active until a time you choose. Under **Security → Account status** on a person's page, or on the **Activate user** page, pick 6 hours, 24 hours, 3 days, 7 days, or a date and time. When it passes, the account goes inactive and every session ends.

Use it for a contractor's fixed term, a temporary account, or a few more days for someone the HR system has already deactivated.

## Accounts from a SCIM source

An account provisioned by an [inbound SCIM source](scim.md#inbound-scim-server) says so on its page, and the fields that source sends are read-only. **Detach** makes it a local account. The **Users** list has a source filter.

## Disable or delete

- **Inactive** stops sign-ins but keeps the account, its groups and its history. Use this when someone leaves.
- **Delete** removes the account, its group memberships and any tokens issued for it. It can't be undone.

Both are pushed to your [SCIM](scim.md) targets.

## Administrators

Administrator access comes from group membership: the **Super Admins** group, or a group with an [admin role](roles.md). Only a Super Admin can change an account that holds an admin role.
