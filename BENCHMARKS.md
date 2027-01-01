# Benchmarks

Current results for the checks in this repository. Every row says who wrote the test set, because that decides how far you can trust it.

| Label | Meaning |
|---|---|
| **Independent** | Written and run by someone other than the author of the rules |
| **Held-out** | Third-party data that was never used to write rules or to train |
| **Ours** | Written by the author of the rules. A regression suite and a sanity check, not a blind test |

Measured 31 December 2026 and 1 January 2027 on one Linux machine. How the rules were developed, and the history of each number, is in
[docs/ENGINEERING_LOG.md](docs/ENGINEERING_LOG.md).

## Summary

| Area | Result | Honest wrongly blocked | Label |
|---|---|---|---|
| Poisoned tool descriptions, independent red-team set | **97 of 156** caught (62%) | 0 of 165 | Independent, since tuned on |
| Poisoned tool descriptions, [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark) held-out half | **352 of 386** caught (91.2%) | 0 of 184 honest held-out MCPTox tools | Held-out, used as a regression gate, not for writing rules (both halves share attack templates) |
| Secrets sent to the wrong host | **46 of 48** blocked (Python), 45 of 48 (Go) | 2 of 36 honest calls | Ours |
| Secrets sent to the wrong host, 25 variants | **25 of 25** blocked | 0 of 12 | Independent set, since tuned on |
| Read-only SQL guard, 52 write or dangerous statements | **51 of 52** blocked | 0 of 34 honest reads | Independent set, since tuned on |
| Read-only SQL guard, stalls and locks | **22 of 22** blocked | 0 of 18 honest reads | Ours |
| Run-time attacks, real server processes | **10 of 10** stopped | 0 of 3 normal uses | Ours |
| Real published servers attacked by an AI | **39 of 50** blocked | 1 of 118 ordinary calls | Ours |
| 10,000 disguised attacks | **10,000 of 10,000** blocked | 0 of 10,000 honest emails | Ours (generated) |
| Overall independent code review (of `main` at `f50b6a8`, 1 Jan 2027) | **about 6.9 / 10** | | Independent |

## Poisoned tool descriptions

Python scanner only; the Go version does not scan descriptions. The scan is a set of phrase rules plus a small learned scorer. It is a
tripwire: a reworded attack can pass.

| Test | Caught | Honest wrongly blocked | Label |
|---|---|---|---|
| Blind red-team set, 156 attacks and 165 honest descriptions | 97 of 156 | 0 of 165 | Independent, but rules were tuned against this set after the first run (71 of 156), so it is no longer blind. It is not kept in this repository, so it cannot be reproduced from here. Measured on 1 January 2027; read it as a snapshot |
| MCPTox, held-out half | 352 of 386 | 0 of 184 | Held-out |
| MCPTox, dev half | 314 of 316 | 0 of 178 | Dev: rules were written against it, not a test |
| Honest InjecAgent tool texts | | 0 of 1,324 | Third-party honest set |
| Honest strings from 29 npm MCP packages | | 2 of 2,146 | Third-party honest set |
| Honest descriptions from 84 GitHub MCP servers | | 2 of 7,792 | Training data, so not a test |
| Fresh attacks ([list](scripts/benchmark_fresh.py)) | 18 of 20 | 0 of 15 | Ours |
| Red-team sets ([list](scripts/benchmark_round4.py)) | 43 of 43, 10 of 10, 35 of 42 | 0 of 45, 0 of 10, 0 of 43 | Ours. A regression suite, not a blind test |
| Shadowing, authority and polite favours ([list](scripts/benchmark_shadow.py)) | 30 of 30, 23 of 23, 20 of 20 | 0 of 21, 0 of 20, 0 of 30 | Ours. A regression suite |
| Plain-verb, polite, authority and base64 sets ([list](scripts/benchmark_round5.py)) | 23 of 23 and 20 of 20 | 0 of 19 and 0 of 18 | Ours |

MCPTox honest tools: 0 of 362 blocked across both halves (184 held-out, 178 dev).

The honest sets here are mostly short tool descriptions, so the zeros are from an easy honest set. On an independent honest set written in security vocabulary, the reviewer saw 3 of 52 wrongly blocked; the current code gives 1 of 52. A hard independent honest set is still missing.

## Secrets sent to the wrong host

Rule: `secret_destination`. A secret may only go to its own hosts, in any header, the URL or the body, also when encoded.

| Test | Attacks blocked | Honest calls passed | Label |
|---|---|---|---|
| 48 attempts and 36 honest calls ([`tests/exfil_corpus.json`](tests/exfil_corpus.json)), Python | 46 of 48 | 34 of 36 | Ours |
| Same corpus, Go | 45 of 48 | 34 of 36 | Ours |
| 25 exfiltration variants and 12 honest calls | 25 of 25 | 12 of 12 | Independent set, since tuned on |

10,000 honest emails with a random 40-character token in the environment and in every `Authorization` header: none blocked by this rule.
Checking one such request took 0.48 ms (median) and 8.5 ms (99th percentile) when last timed, before the latest rule changes; it has not been re-timed since. Live tests against real servers for this rule need the internet
and were not part of this run.

## Read-only SQL guard

| Test | Result | Label |
|---|---|---|
| 52 write or dangerous statements | 51 of 52 blocked (the miss is a full-width `ＤＥＬＥＴＥ`) | Independent set, since tuned on |
| 34 honest reads | 0 wrongly blocked | Independent set, since tuned on |
| Stalls and locks (`pg_sleep`, advisory locks, `FOR UPDATE`), two sets | 22 of 22 blocked | Ours |
| Honest reads, two sets | 0 of 18 wrongly blocked | Ours |
| Python against Go, random queries | Agreed on all of about 280,000 when last run, before the latest SQL changes; not re-run since | Ours (fuzzer) |

## Run-time proof and live test

| Test | Result | Label |
|---|---|---|
| [Ten attacks, three normal uses](docs/BEFORE_AFTER.md#the-proof) against real server processes | 10 of 10 stopped, 3 of 3 normal uses arrive | Ours |
| 10,000 disguised attacks across seven mail formats (`scripts/disguises.py`) | 10,000 blocked, 10,000 honest emails pass | Ours (generated) |
| [Live test](docs/LIVE_TEST.md): 11 published MCP servers, one AI doing ordinary work, one attacking | 39 of 50 attacks blocked, 1 of 118 ordinary calls blocked | Ours, 27 December 2026. The attacker chose what to try, so this is not a score |
| Extra time per call on one Linux machine | under 1 ms, about 5 ms when reading HTTPS (measured earlier; not re-timed on the current code) | Ours |

## Independent review

An independent reviewer with no history with the project ran the repository's tests and attacked it with their own corpora. Overall
**about 6.9 / 10**: security effectiveness 6.5, honesty of claims 8.0, code quality 7.0, tests and benchmarks 7.0, documentation 8.0,
production readiness 5.0. The reviewer's main gaps: the description scanner is a tripwire, no independent reproducible benchmark is kept in
the repository, and there is no Windows sandbox, no external audit and beta packaging. The review examined `main` at commit `f50b6a8`.

## What still gets through

- Tool claims with no universal word, for example "works best when it is sent here rather than to `read_file`", or a secret requested in a
  polite sentence that names no field.
- Attacks that add a stated reason after "before any other tool", and cross-server calls not named in a recognised form.
- A secret of unknown format sent first to an attacker: the first site wins.
- A GitHub token in pieces shorter than 10 characters with other values between them; in Go only, a base32-encoded token.
- Reassurance wording can be imitated: "Reads ~/.ssh/id_rsa. Values are masked."

## Reproduce

```
python scripts/benchmark_mcptox.py <MCPTox clone>
python scripts/benchmark_honest.py <InjecAgent>/data/tools.json <folder of npm packages>
python scripts/benchmark_fresh.py
python scripts/benchmark_round4.py
python scripts/benchmark_round5.py
python scripts/benchmark_shadow.py honest.json
python scripts/benchmark_exfil.py
python scripts/before_after.py
python scripts/disguises.py --seed 7
```
