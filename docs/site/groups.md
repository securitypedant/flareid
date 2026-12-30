# Groups

Groups collect people so you can give them access in one place. Applications receive a person's groups in their sign-in token, and FlareID uses groups for [authentication policies](policies.md), [admin roles](roles.md) and [SCIM](scim.md) scope.

## Static and dynamic groups

| Type | Membership |
|---|---|
| **Static** | People you add by hand, by import, or over SCIM. |
| **Dynamic** | Everyone whose attributes match a rule, such as *department equals Engineering*. Membership updates as attributes change. |

You choose the type when you create the group. A dynamic group can later be **frozen** into a static one with its current members. A static group can't become dynamic.

Groups are flat: a group can't contain another group.

## Create a group

1. Go to **Groups → + New group**.
2. Enter a name and description, and choose **Static** or **Dynamic**.
3. For a dynamic group, add one or more rule conditions. A person must match all of them. Each condition compares an attribute with a value (**=** or **!=**), or is an **expr** written in the [expression language](mappings.md#dynamic-groups), such as `startsWith(department, "eng")`.
4. For a static group, add members.

## A group's page

A group's page has three tabs:

- **Details**: name, description, attributes and managers.
- **Membership**: the rule (dynamic) or the members (static), with search, add and remove.
- **Log**: the group's change history, including who was added or removed, searchable and paged.

## Group managers

Managers can add and remove members and answer membership requests from **My account → Access**, without any admin console access. Add them on the group's page under **Managers**.

## Access requests and reviews

**Requests.** Tick **People can request membership** on a static group, and people can ask for it from **My account → Access**. Requests show up in the console under **Access** and in the notifications bell. Approving one adds the person to the group; app requests assign the person to the app.

**Reviews.** A review certifies the members of chosen groups. Go to **Access → New review**, pick the groups, and decide **Keep** or **Revoke** for each membership. Close the review when you're done. Only members added by hand can be reviewed; dynamic members follow their rule.

## Built-in groups

A group pushed by an [inbound SCIM source](scim.md#inbound-scim-server) keeps the name and members the source gave it; you can add and remove other people, or **Detach** it to make it local.

Built-in groups show the type **Built-in** and can't be deleted.

- **Super Admins**, **Directory Admins**, **Application Admins** and **Auditors**: the groups that grant the built-in [admin roles](roles.md). Otherwise ordinary static groups: you add and remove members by hand. Super Admins has full control of the admin console.
- **SCIM-provisioned users**: every account owned by an inbound SCIM source. Maintained automatically; attach an authentication policy to it to cover them all.
- **SCIM source: \<name\>**: the accounts one inbound SCIM source owns. Maintained automatically; the source's sign-in policy, set on the SCIM page, is attached to it.
- **User Risk: High**, **User Risk: Medium** and **User Risk: Low**: people the [risk engine](risk.md) rates at each level. Maintained automatically, so members can't be edited by hand.

## Bulk actions

On the **Groups** list, select several static groups to turn requests on or off, or add the same people to all of them.
