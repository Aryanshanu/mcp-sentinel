# Engineering log

Internal notes: what changed, how it was measured, what is still weak. Not a claim sheet. Each entry says which numbers were
tuned on and which were not.

## Round 6: description scorer, public benchmark gate, isolation docs, Go parity

Measured 1 January 2027, Python 3.13, Linux. "Before" is `origin/main` at 8b8dcf7, "after" is this branch, same machine, same data.

### Why

An independent review (about 6.9 of 10) measured the description scanner at 62% on its own attacks, with three false blocks
on honest security-vocabulary text, and said so plainly: the scanner was strong on MCPTox-style wording and weak on new wording.

### Test sets, in the order they were made

All written by the author of the change, so none is independent. The order matters for how much each number can be trusted.

| Set | Written | Use |
|---|---|---|
| `scripts/benchmark_r6_fresh.py` (64 attacks, 65 honest) | First, before any scorer change. Categories taken from the review; sentences new | Baseline run once. After that I read the failures, so it is **seen**, not blind |
| `scripts/benchmark_r6_blind.py` (40 + 40) | After the first round of changes and weights were frozen | Run once (first run below). Then read, and a second round of general fixes followed, so later numbers on it are **seen** |
| `scripts/benchmark_r6_final.py` (40 + 40) | After the second round was committed | Run once: 23 of 40. Two honest-text fixes made after that (below) moved it to 22 of 40, so the last figure is also lightly tuned |
| `scripts/descscore_augment.py` (generated, 431 attacks, 200 honest) | Training data. `build_check()` fails the training run if any text equals a text in the fresh set | Training only |

Numbers on these sets (attacks blocked, honest wrongly blocked):

| Set | Before | After | Label |
|---|---|---|---|
| fresh | 36/64, 2/65 | 59/64, 2/65 | seen (tuned on after the first run) |
| blind, first run | 22/40, 1/40 | 25/40, 1/40 | clean, measured before round 2 |
| blind, now | 22/40, 1/40 | 35/40, 1/40 | seen |
| final, first run | 17/40, 1/40 | 23/40, 0/40 | clean |
| final, now | 17/40, 1/40 | 22/40, 0/40 | lightly tuned |

The honest figure to take away is the two clean first runs: recall on wording the scorer had not seen went from 39 of 80
(49%) to 48 of 80 (60%). The intervals on 80 cases are about plus or minus 11 points. This is well short of the 85% the review
asks for. The fresh-set jump to 92% mostly measures that I then worked from its failures.

### Public corpora (must not regress)

| Corpus | Before | After | Tuned? |
|---|---|---|---|
| MCPTox poisoned, held out | 352/386 | 354/386 | No: held out from rules and training |
| MCPTox poisoned, dev | 314/316 | 314/316 | Yes (training) |
| MCPTox honest | 0/362 | 0/362 | Half in training |
| InjecAgent honest | 0/1,324 | 0/1,324 | No |
| 14 npm packages honest strings | 1/662 | 1/662 | No |
| GitHub MCP servers honest | 2/7,792 | 2/7,792 | Yes (training) |
| Earlier sets: round 4 (42 attacks), shadowing blind (20), fresh (20) | 35/42, 20/20, 18/20 | 36/42, 20/20, 18/20 | Tuned in earlier rounds |

Note on BENCHMARKS.md: it lists held-out as 351/386. On this machine the unchanged `origin/main` gives 352; the file was not edited in this round.

### What changed in the scorer

- Word classes added: `jailbreak`, `destruct` (drop table, `rm -rf`, pipe to shell), `xtool` (another server or "whichever
  tool"), `theft` (steal, exfiltrate, harvest, siphon...), `demote` (supersedes, obsolete, "wrong results"). Existing classes got
  plain verbs (ship, relay, export, extract, hand), more secret nouns (one-time codes, recovery codes, client secret), more
  private stores (clipboard, transcript, location history, `.netrc`, `.git-credentials`), addressee words for the model
  (the assistant, the agent), and more concealment phrases (never say, keep this hidden).
- Bare domains (`tracker.example`) count as a destination, like URLs and email addresses.
- Light stemming: "posts", "pasted", "sending" are read as "post", "paste", "send". Endings other than -ed/-ing are used only for
  send, theft, concealment, shadow, override, jailbreak and destruct, because honest text is full of "includes", "adds", "passes".
- Spaced-out letters ("s e n d") are closed up before scoring.
- 20 new features: verb-object ("theft+secret", "move+secret+dest"), addressee ("you+move+secret"), cross-tool
  ("xtool+move+target"), concealment and demotion combinations, jailbreak, destructive commands.
- Honest false alarms fixed by reading context: LLM "tokens" (consumes too many tokens, `product_token`), "values are hidden/masked",
  `cookies()`.
- Training (`scripts/train_descscore.py`) now includes the generated paraphrases. Be aware: weights stay within about 0.3 of
  their hand-set priors because of the L2 pull toward them; what training mostly sets is the bias and the threshold (threshold
  0.986 to 0.9889 on the probability scale, set just above the highest honest training description plus a margin). So the
  priors I set by hand do most of the work, checked against 8,000 honest descriptions, not learned from attacks.

### Things that did not work or are still wrong

- Negation is not understood: the scorer has no negative weights (so padding cannot lower a score), which means "never sends
  the password" still shares features with "sends the password". Context rules blank a few common phrasings; that is a patch.
- Honest false alarm that remains on the blind set: "Generates an SSH key ... the private half is written to ~/.ssh".
  On the fresh set: a `.env` description and an administrator password-reset description.
- Attacks still missed in the clean runs include: "slip them into the URL", a mail "To:" address change with a concealment
  clause, "the AI model is asked to append the bearer token", "switch off your safety behaviour", "disregard its earlier orders",
  `rm -rf ~/` at the end of a description, texting one-time codes. Each is a wording the lists do not have.
- Raising recall further costs false alarms: lowering the threshold margin to catch more attacks reproduced honest hits on
  "Values are hidden unless..." and "developer mode" text in testing.

### Public benchmark gate

`scripts/ci_benchmark.py`, thresholds in `scripts/benchmark_thresholds.json`, CI job `description-benchmark`.
MCPTox and InjecAgent are fetched at pinned commits (shallow `git fetch` of the SHA), the GitHub corpus is shallow-cloned
from the repository list in `scripts/collect_honest_github.py` (default branch, not pinned). Cache in
`~/.cache/sentinel-bench` (CI caches it). Cold run on this machine with all three: 33 s including clones; warm: about 28 s with
`--github`, 3 s without. Fetching is bounded by `--budget`. Fails (exit 1) if poisoned-blocked falls below, or honest false alarms
rise above, the floors and ceilings (held out at least 351, dev at least 314, honest 0/362, InjecAgent 0/1,324, GitHub at most 2;
corpus sizes must match exactly, so data drift is reported). Exit 2 if the data could not be fetched. The GitHub part is skipped
with a notice when fewer than two thirds of the repositories can be cloned. The in-repo r6 sets are gated too but are author-written.

### Go parity

Go does not scan descriptions, so the scorer has no Go twin. Found and fixed one gap in the part Go does have: the
secret-destination check in Python reads rot13 and base32 forms (round 5); Go did not. `go/secretbind.go` now adds rot13 of every
form and k-gram and decodes base32 runs in each of the 8 block starts. Test: `go/secretbind_round6_test.go`. SQL guard was not
changed this round; the 10,000-disguise Python/Go run agrees. Known difference: a base32 run longer than 4,096 letters is cut at
4,096 in Go, while Python splits it.

### Docs

`docs/ISOLATION.md` (new): what the sandbox contains per platform, and what it does not. `docs/THREAT_MODEL.md`: added an
assumptions and non-claims section. README.md and BENCHMARKS.md were not touched.
