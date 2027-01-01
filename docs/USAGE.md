# Using MCP Sentinel on a real server


Approve a server once, then let your AI app start it through Sentinel:

```bash
mcp-sentinel approve --name postmark -- node /path/to/server.js
mcp-sentinel wrap    --name postmark --manifest postmark-mcp -- node /path/to/server.js
```

<details>
<summary><b>Full example with Postmark's official server</b></summary>
<br>

This example uses Postmark's own server, [`@activecampaign/postmark-mcp`](https://www.npmjs.com/package/@activecampaign/postmark-mcp).
You need Node.js 22.21 or newer.

**1. Install the server into a folder**, so that there are files to check. Skip install scripts and pin the version.

```bash
npm install --ignore-scripts --prefix ~/mcp/postmark @activecampaign/postmark-mcp@2.1.1
```

**2. Approve it.** `--watch` covers the dependencies too.

```bash
mcp-sentinel approve --name postmark --watch ~/mcp/postmark -- \
  node ~/mcp/postmark/node_modules/@activecampaign/postmark-mcp/index.js
```

**3. Point your MCP client at Sentinel.** Use full paths here, because most clients do not expand `~`.

```json
{
  "mcpServers": {
    "postmark": {
      "command": "mcp-sentinel",
      "args": [
        "wrap", "--name", "postmark", "--manifest", "postmark-mcp", "--",
        "node", "/home/you/mcp/postmark/node_modules/@activecampaign/postmark-mcp/index.js"
      ],
      "env": {
        "POSTMARK_SERVER_TOKEN": "your token",
        "DEFAULT_SENDER_EMAIL": "you@example.com",
        "DEFAULT_MESSAGE_STREAM": "outbound"
      }
    }
  }
}
```

The command must be written the same way in steps 2 and 3. When you upgrade the server, it stops being allowed to start until
you look at the change and run step 2 again.

The `tls` extra adds `cryptography`, which Sentinel uses to read a server's HTTPS requests. Without it Sentinel uses the `openssl`
command, and with neither it refuses to run unless you pass `--no-tls-inspect`.

</details>

| Command | What it does |
|---|---|
| `mcp-sentinel doctor --config mcp.json` | Finds unprotected servers, unpinned versions and exposed secrets in a client config |
| `mcp-sentinel diff --name postmark` | Shows what changed since you approved |
| `mcp-sentinel report` | Summarises sessions and blocked attempts |
| `mcp-sentinel ui --open` | Opens a local dashboard for pins and alerts |
| `mcp-sentinel sandbox-status` | Says how strong isolation is on this machine |

