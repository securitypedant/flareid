# MCP server

FlareID has a built-in [Model Context Protocol](https://modelcontextprotocol.io) server, so AI assistants such as Claude, Cursor, VS Code and Devin can manage the identity provider for you: find a user, add them to a group, review access requests, read the log.

## Switch it on

1. Go to **Integrations → MCP server**.
2. Select **Switch on**.
3. Copy the **MCP server URL** (`https://<your hostname>/mcp`).

While it's off, `/mcp` doesn't answer and no assistant can connect.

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

- **Only what your role allows.** Every provisioning [API](api.md) operation is a tool, and an assistant sees only the ones your administrator role permits. A Help desk role gets help-desk tools; a Super Admin gets everything.
- **Only administrators can connect.** People without an administrator role are refused at sign-in.
- **Everything is logged under your name**, marked as coming through MCP, in **Log**.
- **The same rules as the console.** Validation and guards are the API's own; for example, you can't delete your own account through an assistant either.
- **Some operations are left out:** first-run setup, the emergency administrator reset and whole-database backup and restore.

## Disconnect an assistant

**Integrations → MCP server → Connected assistants** lists every assistant holding access, and for whom. The disconnect icon revokes it; it has to sign in again to come back. Switching the MCP server off stops every assistant at once.
