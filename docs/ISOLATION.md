# Sandbox and isolation: what is and is not contained

Written from the code in [sentinel/sandbox.py](../sentinel/sandbox.py). Where a statement is about tests, the test is named.
The sandbox is optional and off unless you pass `--sandbox` (or `--require-sandbox`, which refuses to start without one).

## Summary by platform

| Platform | Backend | Files | Network | Status |
|---|---|---|---|---|
| Linux | `bubblewrap` (`bwrap`), plus `pasta` for the network | Whole filesystem read-only; listed credential folders hidden; only declared paths writable | Hard: the server can reach only Sentinel's proxy port, via `pasta`. Without `pasta`, or when `bwrap` is blocked, the network is cooperative (the server is asked to use the proxy; nothing forces it) | Tested in CI on Ubuntu (`postmark attack repro`, `case 7 DNS leak`, `Live servers`). Ubuntu 24.04 blocks unprivileged user namespaces by default, so `bwrap` fails there until an administrator relaxes `kernel.apparmor_restrict_unprivileged_userns`; CI does that with `sysctl`. `sentinel sandbox-status` says which case you are in |
| macOS | `sandbox-exec` (Seatbelt) | Listed credential folders denied | Hard, loopback only | Tested in CI on macOS. `sandbox-exec` is deprecated by Apple |
| Windows | None native | None | None. A server that ignores the proxy variables gets through (case 6a documents this) | Not isolated. Use Docker or WSL2 if you need containment |
| Any, with `--sandbox docker` | Docker container | Read-only root, workspace mounted read-only, all capabilities dropped, `no-new-privileges` | The container is pointed at a proxy on the host with `host.docker.internal`; this is cooperative, since the container keeps its normal network | Command construction is unit-tested. The backend has not been run end to end in CI |

## What the Linux sandbox does

- Mounts `/` read-only inside a new PID, IPC and UTS namespace, with `--die-with-parent` and `--new-session` (no controlling terminal).
- Re-binds as writable only the directories the profile lists, and a private `/tmp`.
- Hides credential locations by putting an empty tmpfs (directories) or `/dev/null` (files) over them, and hides
  Sentinel's own state directory and a few sockets of services outside the sandbox.
- With `pasta`: gives the server a network namespace containing only a loopback interface, and forwards one port of the
  host's loopback to it. There is no route to the internet, so a server that opens its own socket fails. DNS lookups fail
  too, which is what the DNS-leak test checks.

## What it does not do

- **It is not a file-read sandbox.** The root is mounted read-only but readable. Only the known credential folders are hidden;
  any other file your user can read, the server can read. `read_paths` in a profile is not enforced.
- **No system-call filter.** There is no seccomp profile. A kernel bug or a permissive namespace setting is a way out.
- **No resource limits.** Nothing limits CPU, memory, disk writes inside the allowed directories, or the number of processes.
- **Allowed hosts are reachable on any port.** A host allowlist names hosts, not ports. A wildcard such as `*.example.com`
  allows every subdomain, including ones an attacker can register under a shared domain.
- **It does not see what goes through an allowed host.** Data can be sent to a host you allowed, inside a request you did
  not intend. That is what the content checks (recipient comparison, secret-destination binding) are for; they are separate,
  described in the [threat model](THREAT_MODEL.md), and not perfect.
- **The server still talks to your AI client.** Whatever the server returns as tool output reaches the model.
- **Windows.** No containment at all (see the table).
- **Go version.** The Go binary has no sandbox; it does pinning, tool checks, mail rules, host allowlist, credential
  placeholders, SQL check and signed profiles.

## How to check what you have

    mcp-sentinel sandbox-status --json

`available` says whether a backend works at all; `net_isolation` says `hard-loopback-only`, `hard-offline`, `cooperative` or
`none`; `notes` says why a backend was rejected. If you need the network guarantee, start with `--require-sandbox`, which
refuses to run when it cannot be had.
