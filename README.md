# homelab-forensics MCP server

Local, dependency-free MCP server (stdio JSON-RPC) that turns the manual forensics
from the account/archive investigation into reusable tools. Runs as `node server.mjs`
and speaks MCP `2025-06-18` (also answers older initialize handshakes).

## Tools

| Tool | What it does |
|---|---|
| `archive_inventory` | Lists archives/backups (zip/tar/7z/img/bak/…) with size + mtime, newest first. Metadata only. |
| `credential_sweep` | Finds credential-class files (MFA backup codes, private keys, `.env`, authkeys, history files) and reports mode + `chmod 600` advice. Never reads contents. |
| `git_inventory` | Every checkout under a root: masked remote, branch, dirty-path count. |
| `search_mentions` | Literal case-insensitive search; credential-class files are listed with redacted lines. |
| `github_public_profile` | Public GitHub API profile for a handle (created/updated/public repos/blog). |
| `account_recovery_plan` | Legitimate recovery checklist (email reset → backup code → support with ownership proof). Refuses cracking, session theft, captcha bypass, social engineering. |

All path-taking tools are confined to `/home/athul`; `/proc`, `/sys`, `/dev`, `/run`,
`/root` are refused. Results are JSON text.

## Wire it into DSH

Already live in the `web` profile via `~/.dsh/profiles/web/cordis.patch.yml`:

```yaml
- insert:
    - id: homelab-mcp
      name: "@deepseek-ai/dsh-mcp-client"
      config:
        serverName: homelab
        transport: stdio
        command: node
        args: ["/home/athul/Projects/homelab-mcp/server.mjs"]
        failOnStartupError: false
        toolCallTimeoutMs: 45000
```

Tools surface as `mcp__homelab__<tool>`. Edit that row to change config; deleting the
row and reloading removes the server.

Portable alternative: this directory is also a configuration-only bundle
(`dsh.bundle.patch` → `cordis.patch.yml`, same insert row). Install it with
`plugin_manager` instead of the profile row — **not both**, or `serverName: homelab`
collides.

## Test by hand

```sh
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | node /home/athul/Projects/homelab-mcp/server.mjs
```

## Safety model

- Read-only: no writes, deletes, chmods, or extracts. Recommendations are text.
- Credential files: never opened for content; `search_mentions` redacts their lines.
- Public internet: only `api.github.com/users/<login>`, unauthenticated.
- Recovery help only for accounts the caller owns, via the providers' own channels.
