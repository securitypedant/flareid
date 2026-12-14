# MCP server

FlareID has a built-in [Model Context Protocol](https://modelcontextprotocol.io) server, so AI assistants such as Claude, Cursor, VS Code and Devin can manage the identity provider for you: find a user, add them to a group, review access requests, read the log.

## Switch it on or off

It's on by default. **Integrations → MCP server** shows the **MCP server URL** (`https://<your hostname>/mcp`) and a switch to turn it off. While it's off, `/mcp` doesn't answer and no assistant can connect.

## Connect an assistant

Add the URL as a remote (Streamable HTTP) MCP server. For example, in Claude Code:

```sh
claude mcp add --transport http flareid https://idp.example.com/mcp
```

In clients configured with JSON (Cursor, VS Code, Claude Desktop):

```json
{ "mcpServers": { "flareid": { "url": "https://idp.example.com/mcp" } } }
```

The first time, the assistant opens a browser. You sign in to FlareID as usual, with your second factor, and approve the access. The assistant registers itself; there's nothing to create first.

## What an assistant can do

- **Everyone gets their own account.** Anyone who can sign in can connect, and gets tools for their profile, groups, apps, sessions, sign-in history, second factors and access requests (`get_me`, `get_me_*`, `post_me_*`).
- **Administrators also get what their role allows.** Every provisioning [API](api.md) operation is a tool, and an assistant sees only the ones the person's administrator role permits. A Help desk role gets help-desk tools; a Super Admin gets everything, including backup and first-run setup.
- **Everything is logged under your name**, marked as coming through MCP, in **Log**.
- **The same rules as the console.** Validation and guards are the API's own; for example, you can't delete your own account through an assistant either.
- **Two operations are left out:** restore and the emergency administrator reset. Both accept only the bootstrap token, because they can replace or take over the whole instance. Photo upload is left out too, because it needs a binary file.

## Disconnect an assistant

**Integrations → MCP server → Connected assistants** lists every assistant holding access, and for whom. The disconnect icon revokes it; it has to sign in again to come back. Switching the MCP server off stops every assistant at once.
