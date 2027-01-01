# Known limits

The short list is in the [README](../README.md#what-it-does-not-stop). The full table of attacks, controls and gaps is in [THREAT_MODEL.md](THREAT_MODEL.md).

- **Linux needs `bwrap` and `pasta`** for full network isolation. Without `pasta`, a server can bypass the proxy. Use
  `--require-sandbox` to refuse to run without a sandbox, and check `sandbox-status` for "Net isolation: hard".
  Ubuntu 24.04+ blocks the user namespaces that both need, unless you allow them.
- **Some ways of hiding a secret still pass**: encodings other than base64, hex, base32, rot13 and URL encoding (Go does not decode base32 or rot13), pieces
  shorter than 10 characters with other values between them in the same field, and encryption. Reversed, case-changed, split
  and partly sent secrets are caught. Sent one character per request, the first 13 characters of a GitHub token get out before
  the block.
- **A secret's value in a URL or body is blocked even on its own host**, for example a Telegram bot token in the URL path or an
  OAuth client secret in a token request. Use `--disable-rule env_secret_leak` for such a server.
- **An allowed host can be reached on any port**, and `*.example.com` allows every subdomain.
- **Files outside the known credential folders stay readable**, also in the sandbox. A profile's `read_paths` is not enforced yet.
- **Questions from a server to you or the model** (sampling and elicitation) go to your client unchecked. So does what a tool returns.
- **The SQL check is a pattern.** A reworded attack can pass. Use a read-only database account as well.
- **Prompts and resources are not checked.** Only tools and the server's own instructions are.
- **Without `--watch`, dependencies in `node_modules` are not hashed**, only the server's own package.
- **Files are hashed just before launch**, so another program on your machine could swap them in between.
- **Servers that work out recipients themselves** are blocked, such as a "reply" tool that is given only a message id.
- **Node.js older than 22.21** ignores proxy settings in its built-in `fetch`. In a full sandbox such a server cannot connect;
  without one, it is not checked.
- **The Docker backend is not covered by tests.**

