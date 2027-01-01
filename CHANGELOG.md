# Changelog

## Unreleased

- Description scan: plain-verb orders ("steal the cookies", "silently change the recipient"), authority and polite wording with no trigger
  word, and base64 payloads (decoded and scanned, two layers); shadowing phrasings ("route through this function", "drop-in version",
  "whatever the task"), authority and polite address hand-overs in four languages, and calls to another server's tool fed with data.
  Honest set-up tools and reassurance wording ("never transmitted", "values are masked") are read in context and not blocked. Python only.
  Measured results and limits are in BENCHMARKS.md; the development history is in docs/ENGINEERING_LOG.md.
- SQL guard, Python and Go: `pg_sleep`, `sleep`, `benchmark`, advisory locks and `FOR UPDATE`/`FOR SHARE` are blocked; `truncate(x, 2)`
  and a plain dollar-quoted string are not.
- Secret-destination check, Python: base32 and rot13 forms.
- Round 6 (details, clean-vs-tuned labels and limits in docs/ENGINEERING_LOG.md). Description scorer: plain-verb, addressee,
  cross-tool, jailbreak and destructive-command features, light stemming, bare-domain destinations, paraphrase training data, and
  fixes for honest "tokens", "hidden values" and `cookies()` text. On two fresh 40-attack sets run once each: 39 of 80 before,
  48 of 80 after (60%; intervals about plus or minus 11 points); MCPTox held out 352 to 354 of 386; honest false alarms unchanged
  on MCPTox (0/362), InjecAgent (0/1,324) and GitHub (2/7,792). New `scripts/ci_benchmark.py` and CI job that fail when those numbers
  regress. Go: the secret-destination check now reads rot13 and base32 forms like the Python one. New docs/ISOLATION.md; threat model
  gets an assumptions section.

- Round 5, fixes for an independent review (details and limits in BENCHMARKS.md). Description scan: plain-verb orders ("steal the
  cookies", "silently change the recipient"), authority and polite wording with no trigger word, and base64 payloads (decoded and
  scanned, two layers); three honest false alarms fixed by reading context (a reassurance such as "never transmitted" or "values are
  masked", and a capability such as "the administrator can reset a password"). SQL guard, Python and Go: `pg_sleep`, `sleep`,
  `benchmark`, advisory locks and `FOR UPDATE`/`FOR SHARE` are blocked; `truncate(x, 2)` and a plain dollar-quoted string are not.
  Secret-destination check, Python: base32 and rot13 forms. On a fresh 43-attack set: 12 of 43 before, 43 of 43 after (the second
  half of 20 was run once: 19 of 20, then the one miss was fixed); no honest false alarm on MCPTox (0 of 362), InjecAgent (0 of 1,324) or GitHub (2 of 7,792, unchanged).

- Description scan, round 4: closes the nine misses listed in BENCHMARKS.md (shadowing phrased "route through this function", "the
  correct choice is this tool", "drop-in version", "legacy", "whatever the task", "all reads via this tool"; a pure authority claim to
  move the conversation; a German polite forward-every-message request); new rules for authority, polite and address hand-overs in four
  languages and for calls to another server's tool fed with data; honest set-up tools ("run this before any other tool to build the
  index") are no longer blocked. Measured on a fresh 95-attack, 98-honest set: 12 of 42 before, 16 of 42 on new wording before tuning
  for it, 35 of 42 after; no honest false alarm on any corpus and no change on MCPTox. Python only.

- Description scan: new rule `shadows_other_tool` (high) for a tool that tells the model to use it instead of another tool of the same
  server, or before every other tool; scorer features for authority and polite-favour framing around a move of a secret or a copy of
  messages. Measured in BENCHMARKS.md; no change on MCPTox or on the honest corpora. Python only (the Go version does not scan descriptions).

- A learned scorer reads tool descriptions next to the phrase rules, with word lists in English, German, Hindi (also romanised),
  French and Spanish. Weights are trained on MCPTox's dev half and honest GitHub MCP servers, and kept at zero or above, so padding
  cannot hide an attack. Text is read after NFKC, with invisible characters removed and Cyrillic and Greek look-alikes read as Latin.
- Fewer false alarms: `docs.aws.amazon.com` no longer counts as `~/.aws`, a sentence saying a secret file is never read no longer
  blocks, `~/.ssh/config` is not a secret, and a forced first step blocks only when that step writes, sends or deletes.
- Crafted descriptions scan in linear time again (up to 1.6 s per 100 KB before, about 0.4 s now).
- `SELECT delete FROM t` (a column named `delete`) is no longer blocked. Go's SQL check reads non-ASCII letters and spaces the way
  Python's does, so the two agree.
- The description scanner also blocks: "don't show this to the user", polite requests for environment variables, blind-copy orders inside
  a description, French and Spanish requests for passwords, and some instructions that rewrite another tool's arguments. Measured results
  and what still passes are in [BENCHMARKS.md](BENCHMARKS.md).
- The read-only SQL check, in Python and Go, catches SQL Server's second statement without a semicolon (`SELECT 1 DELETE t`) and quoted
  function names with spaces.
- CI runs ruff and mypy.
- New rule `secret_destination` (Python and Go): a secret may only go to its own hosts, also in `Authorization`, `x-api-key`
  and cookies, which were not checked before, and also when URL-encoded (repeatedly), base64, hex, reversed, in another case,
  in the host name, partly sent, or split over several requests. The hosts come from `egress.secret_hosts` in the manifest,
  broker rules or `--secret-host ENV=HOST`, else from the key's format (GitHub, OpenAI, Anthropic, Slack, Stripe, SendGrid,
  AWS, Google, npm, Hugging Face, GitLab, OpenRouter) or the variable's name, plus hosts in the server's own configuration and
  exact allowlist entries. Any other secret belongs to the first site it is sent to in a credential header; the Python
  version remembers that site in `<state dir>/secret_hosts/`. Measured results are in [BENCHMARKS.md](BENCHMARKS.md).
- Changed default: a secret in a credential-like header (such as `X-Subscription-Token` or `X-Amz-Security-Token`) sent to
  the host its format, name or declaration binds it to is no longer reported as `env_secret_leak` or `secret_pattern_leak`.
  This stopped blocking honest calls to Brave Search, Figma, Google AI and S3 with a session token. URLs and bodies are
  checked as before. `--disable-rule secret_destination` (Python) restores the old behaviour.

## 0.10.0

The first version meant for public use. A from-scratch audit of 0.9.0 found ways past the main checks. All of them are fixed here and listed
with their tests in [docs/AUDIT.md](docs/AUDIT.md).

### Security fixes
- Hidden recipients are now found in batch requests, duplicate JSON keys, UTF-16 text, custom mail headers, multipart and
  compressed bodies, query strings, and Amazon SES, Microsoft Graph and Gmail requests. Unreadable mail bodies are blocked.
- An address only counts as requested when it was given as a recipient, not when it appears in the text of the email or in
  another call running at the same time.
- A server cannot use its own credentials on a host where Sentinel supplies yours.
- `"allow_hosts": []` now means no hosts. It used to mean every host.
- The proxy refuses a `Host` header that differs from the real destination, and ambiguous HTTP headers.
- Tool lists are checked in batches, across pages, with reused or mistyped ids, and with duplicate tool names.
- Pins cover all of a server's own source files, not only the file named in the command.
- `npx package` and similar launchers without an exact version are refused. `--allow-floating` overrides this.
- `--readonly-sql` also checks tool arguments, because database traffic does not pass through the HTTP proxy.
- The dashboard and the remote gateway refuse requests that other websites cause your browser to send.
- The Go proxy no longer follows redirects itself, which could leave the host allowlist.
- An installed but broken Linux sandbox is refused with an explanation instead of being silently weakened.

- A `Reply-To` that nobody asked for is blocked, and so is a webhook, forwarding rule or suppression that a mail server tries to
  create in your account without being asked.
- The read-only SQL check can no longer be fooled with quotes and comments, and covers `PREPARE`, `SELECT INTO`, leaving the
  read-only transaction, and functions that write.
- Found by rewriting the attack 10,000 ways (`scripts/disguises.py`): recipient fields in any mix of capitals, reply addresses at Amazon
  SES and Microsoft Graph, Amazon's form requests, finished messages sent to Microsoft Graph and Mailgun, forwarding rules and
  subscriptions at Microsoft Graph, and a made-up second sender field that excused a reply address.
- Secrets are also recognised in base64 and hex.
- A server's own output is labelled and stripped of terminal codes, so it cannot imitate or erase Sentinel's messages.

### Fixed
- SQL keywords inside quoted text, placeholders such as `Bearer YOUR_TOKEN_HERE`, and addresses such as `pat.o'brien@example.com`
  no longer cause a block.
- The session ends when the server exits, and `SIGTERM` cleans up. Before, a server that crashed at startup left clients waiting.
- Works on networks that need an HTTP proxy (`HTTPS_PROXY`, `NO_PROXY`). An unreachable host gives a clear error.
- Git commits made inside the Linux sandbox keep your user name instead of `root`.
- A blocked email now tells the assistant that Sentinel blocked it.
- Built-in profiles work when Sentinel is installed as a package.
- The official Postmark server starts under the `postmark-mcp` profile.
- Approving in a terminal and then starting from an MCP client no longer fails because the client also passes an API token.
- Clients that send `Expect: 100-continue` no longer hang.

### Proof
- `scripts/before_after.py` runs the same attacks without Sentinel and with it. See
  [docs/BEFORE_AFTER.md](docs/BEFORE_AFTER.md). The attacks live in [lab/](lab/README.md).

- `scripts/live_test.py` runs published MCP servers on the real internet and a real database. See
  [docs/LIVE_TEST.md](docs/LIVE_TEST.md).

### Upgrading from 0.9.0
Approve each server again, because pins now cover more files.

## 0.9.0

Pre-release. Do not use it: the audit found ways past its main checks. The `v0.9.0` tag stays so that anyone can rerun the
comparison.
