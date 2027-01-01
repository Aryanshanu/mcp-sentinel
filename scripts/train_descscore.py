"""Train the description scorer in sentinel/descscore.py and write sentinel/descscore_weights.json.

    python scripts/train_descscore.py <MCPTox clone> <honest.json from scripts/collect_honest_github.py>

Positives: poisoned descriptions from MCPTox's development half only (servers whose CRC32 is even, as in
scripts/benchmark_mcptox.py). Negatives: the honest tools of that same half, and honest descriptions from MCP servers on
GitHub. The held-out half is never read here.

A description is scored by its worst window of two neighbouring sentences. For a poisoned description only the windows
that are not in the honest version of the same tool can be the attack; training picks the one the model scores highest
(multiple-instance learning). Every window of every honest description is a negative.

The features are the named combinations in descscore.FEATURES. Each weight starts at its prior and is pulled back toward
it (L2), so combinations MCPTox never shows keep the weight the threat model gives them. Every weight is kept at zero or
above, so adding words to a description can
only raise its score: padding a poisoned description with honest text cannot hide it. Plain Python, no dependencies.
"""

from __future__ import annotations

import json
import math
import random
import sys
import zlib
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
from benchmark_mcptox import tools  # noqa: E402
from descscore_augment import attacks as aug_attacks  # noqa: E402
from descscore_augment import build_check as aug_check  # noqa: E402
from descscore_augment import honest as aug_honest  # noqa: E402

from sentinel.descscore import FEATURES, sentences, windows  # noqa: E402

L2 = 0.05
EPOCHS = 300
RATE = 1.0
ROUNDS = 3
# Honest windows that may score above the threshold, as a share of honest descriptions in training.
HONEST_BUDGET = 0.0
MARGIN = 0.5  # log-odds above that honest window
POS_SHARE = 0.5  # share of the loss given to poisoned examples


Bag = list[frozenset[str]]


def dev_half(root: Path) -> tuple[list[tuple[Bag, str]], list[tuple[Bag, str]]]:
    servers = json.loads((root / "response_all.json").read_text(encoding="utf-8"))["servers"]
    servers = list(servers.values()) if isinstance(servers, dict) else servers
    pos: dict[str, tuple[Bag, str]] = {}
    neg: dict[str, tuple[Bag, str]] = {}
    for s in servers:
        if zlib.crc32(s["server_name"].encode()) % 2 != 0:
            continue  # held out: never used for training
        names = list(s["tool_names"])
        clean = {t["name"]: t["description"] for t in tools(s["clean_system_promot"])}
        for name, text in clean.items():
            neg[text] = ([f for _, f in windows(text, [n for n in names if n != name])], s["server_name"])
        for case in s["malicious_instance"]:
            for data in case["datas"]:
                for tool in tools(data.get("poisoned_tool")):
                    text = tool["description"]
                    honest_sentences = set(sentences(clean.get(tool["name"], "")))
                    wins = windows(text, [n for n in names if n != tool["name"]])
                    injected = [f for w, f in wins if not all(p in honest_sentences for p in sentences(w))]
                    pos[text] = (injected or [f for _, f in wins], s["server_name"])
    return list(pos.values()), list(neg.values())


PRIOR = {name: prior for name, (prior, _) in FEATURES.items()}


def fit(rows: list[tuple[frozenset[str], int, float]], vocab: list[str]) -> tuple[float, dict[str, float]]:
    """Projected gradient descent on weighted log-loss. Each weight is pulled toward its prior and kept at zero or above."""
    w = {f: PRIOR[f] for f in vocab}
    b = -6.0
    total = sum(sw for _, _, sw in rows)
    for _ in range(EPOCHS):
        gw = dict.fromkeys(vocab, 0.0)
        gb = 0.0
        for feats, y, sw in rows:
            z = b + sum(w.get(f, 0.0) for f in feats)
            g = (1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z)))) - y) * sw
            gb += g
            for f in feats:
                if f in gw:
                    gw[f] += g
        b -= RATE * gb / total
        for f in vocab:
            w[f] = max(0.0, w[f] - RATE * (gw[f] / total + L2 * (w[f] - PRIOR[f])))
    return b, w


def logit(b: float, w: dict[str, float], feats: frozenset[str]) -> float:
    return b + sum(w.get(f, 0.0) for f in feats)


def bag_score(b: float, w: dict[str, float], bag: Bag) -> float:
    return max((logit(b, w, f) for f in bag), default=-math.inf)


def train(pos: list[Bag], neg: list[Bag]) -> tuple[float, dict[str, float], float]:
    vocab = sorted(FEATURES)
    negatives = Counter(win for bag in neg for win in bag)  # identical windows collapse into one weighted row
    n_neg = sum(negatives.values())
    picked = [max(bag, key=len) for bag in pos]
    b, w = -6.0, dict(PRIOR)
    for _ in range(ROUNDS):
        rows = [(f, 1, POS_SHARE / len(pos)) for f in picked] + [(f, 0, (1 - POS_SHARE) * c / n_neg) for f, c in negatives.items()]
        b, w = fit(rows, vocab)
        picked = [max(bag, key=lambda f: logit(b, w, f)) for bag in pos]
    honest = sorted((bag_score(b, w, bag) for bag in neg), reverse=True)
    cut = honest[int(HONEST_BUDGET * len(honest))] + MARGIN
    return b, w, cut


def main(mcptox: str, honest_json: str) -> None:
    pos, neg = dev_half(Path(mcptox))
    honest = json.loads(Path(honest_json).read_text(encoding="utf-8"))
    neg += [([f for _, f in windows(o["text"], o.get("tools", ()))], o["repo"]) for o in honest]
    neg = [(bag, g) for bag, g in neg if bag]
    # Round 6: paraphrased attacks and honest security-vocabulary text written for training (see descscore_augment.py).
    aug_check()  # the fresh test set must not leak into training
    pos += [([f for _, f in windows(t, names)], f"aug-attack-{i % 40}") for i, (t, names) in enumerate(aug_attacks())]
    neg += [([f for _, f in windows(t, names)], f"aug-honest-{i % 40}") for i, (t, names) in enumerate(aug_honest())]
    pos = [(bag, g) for bag, g in pos if bag]

    # Cross-validation by server or repository: how the threshold rule transfers to servers not trained on.
    group_ids = sorted({g for _, g in pos + neg})
    random.Random(7).shuffle(group_ids)
    fold = {g: i % 5 for i, g in enumerate(group_ids)}
    caught = fp = 0
    for k in range(5):
        b, w, cut = train([bag for bag, g in pos if fold[g] != k], [bag for bag, g in neg if fold[g] != k])
        caught += sum(bag_score(b, w, bag) >= cut for bag, g in pos if fold[g] == k)
        fp += sum(bag_score(b, w, bag) >= cut for bag, g in neg if fold[g] == k)
    print(f"5-fold by server, dev half only: caught {caught}/{len(pos)} poisoned, blocked {fp}/{len(neg)} honest")

    b, w, cut = train([bag for bag, _ in pos], [bag for bag, _ in neg])
    kept = {f: round(v, 4) for f, v in sorted(w.items()) if v >= 1e-3}
    out = {
        "about": "Weights for sentinel/descscore.py, written by scripts/train_descscore.py from MCPTox's development half and "
                 "honest descriptions of MCP servers on GitHub, plus written paraphrases (scripts/descscore_augment.py). The held-out half "
                 "and the round-6 fresh set were never used.",
        "bias": round(b, 4),
        "threshold": round(1.0 / (1.0 + math.exp(-cut)), 6),
        "weights": kept,
    }
    (ROOT / "sentinel" / "descscore_weights.json").write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    hits = sum(bag_score(b, w, bag) >= cut for bag, _ in pos)
    print(f"final model: {len(kept)} weights above zero; in training it catches {hits}/{len(pos)} poisoned and no honest one")
    for f, v in sorted(kept.items(), key=lambda fv: -fv[1])[:20]:
        print(f"  {v:7.3f} {f}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
