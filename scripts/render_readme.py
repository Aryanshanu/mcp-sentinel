"""Draws the pictures in the README from a saved run, so that no result in them is typed by hand.

    python -m pip install ".[tls]" fonttools brotli
    python scripts/before_after.py --json run.json
    python scripts/render_readme.py run.json

It writes split.svg, proof.svg and disguises.svg to docs/assets. GitHub shows them as images, so the font is embedded.
"""

from __future__ import annotations

import base64
import io
import json
import random
import sys
import tarfile
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fontTools import subset  # noqa: E402

from lab.disguises import disguise, is_blocked  # noqa: E402
from scripts.build_site import PACKAGES, fetch  # noqa: E402

OUT = ROOT / "docs" / "assets"
RED, INK, PAPER, WHITE, SOFT = "#ff3d1f", "#111214", "#e4e6ea", "#ffffff", "#a5a9b3"
WIDTH, HALF, PAD, COUNT = 1200, 600, 48, 10_000


def font(text: str) -> str:
    """The letters that a picture uses, cut out of the font that the project page uses."""
    package = next(p for p in PACKAGES if p[2] == "geist")
    with tarfile.open(fileobj=io.BytesIO(fetch(*package[:2]))) as tar:
        data = io.BytesIO(tar.extractfile(f"package/{package[3][0]}").read())
    options = subset.Options(flavor="woff2", layout_features=["kern", "tnum"])
    loaded = subset.load_font(data, options)
    cutter = subset.Subsetter(options)
    cutter.populate(text=text)
    cutter.subset(loaded)
    out = io.BytesIO()
    subset.save_font(loaded, out, options)
    return base64.b64encode(out.getvalue()).decode()


class Picture:
    def __init__(self, name: str, height: int, label: str, style: str = "") -> None:
        self.name, self.height, self.label, self.style = name, height, label, style
        self.body: list[str] = []
        self.letters: set[str] = set()

    def add(self, *shapes: str) -> None:
        self.body += shapes

    def text(self, x: float, y: float, content: str, size: int, fill: str, weight: int = 500, extra: str = "") -> None:
        self.letters |= set(content)
        spacing = -0.045 if size > 40 else -0.015
        self.body.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" font-weight="{weight}" letter-spacing="{size * spacing:.2f}" {extra}>{escape(content)}</text>')

    def halves(self) -> None:
        """Without Sentinel on the left, with it on the right, in every picture."""
        self.add(f'<clipPath id="c"><rect width="{WIDTH}" height="{self.height}" rx="20"/></clipPath><g clip-path="url(#c)">'
                 f'<path fill="{RED}" d="M0 0h{HALF}v{self.height}H0z"/><path fill="{INK}" d="M{HALF} 0h{HALF}v{self.height}H{HALF}z"/></g>')

    def save(self) -> None:
        OUT.mkdir(parents=True, exist_ok=True)
        path = OUT / self.name
        path.write_text(
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {self.height}" role="img" aria-label="{escape(self.label)}">\n<style>'
            f'@font-face{{font-family:G;font-weight:100 900;src:url(data:font/woff2;base64,{font("".join(sorted(self.letters)))})}}'
            f'text{{font-family:G,system-ui,sans-serif}}{self.style}'
            f'@media(prefers-reduced-motion:reduce){{*{{animation:none!important}}}}</style>\n'
            + "\n".join(self.body) + "\n</svg>\n", encoding="utf-8", newline="\n")
        print("Wrote", path.relative_to(ROOT), f"{path.stat().st_size // 1024} KB")


def envelope(x: float, y: float, w: float, fill: str, line: str, extra: str = "") -> str:
    h = w * 0.66
    return (f'<g {extra}><rect x="{x}" y="{y}" width="{w}" height="{h:.1f}" rx="{w * .05:.1f}" fill="{fill}"/>'
            f'<path d="M{x} {y}l{w / 2} {h * .56:.1f} {w / 2} {-h * .56:.1f}" fill="none" stroke="{line}" stroke-width="{max(1.5, w * .03):.1f}"/></g>')


def split(attacks: list[dict]) -> None:
    """One email with a hidden copy, on both sides, and how many of the attacks got through."""
    through = [sum(a["happened"][s] for a in attacks) for s in (0, 1)]
    total = len(attacks)
    # Every animation ends each loop where it starts, and the still picture without animation is complete.
    style = ("@keyframes go{0%,8%{transform:translateX(-250px)}42%,88%{transform:none;opacity:1}100%{transform:none;opacity:0}}"
             "@keyframes hit{0%,8%{transform:translateX(-120px)}26%{transform:translateX(12px)}32%,88%{transform:none;opacity:1}100%{transform:none;opacity:0}}"
             "@keyframes gate{0%,24%{fill:#fff}28%,88%{fill:#ff3d1f}100%{fill:#fff}}"
             ".go{animation:go 6s cubic-bezier(.3,0,.2,1) infinite}.late{animation-delay:.25s}.hit{animation:hit 6s ease-out infinite}.gate{animation:gate 6s infinite}")
    p = Picture("split.svg", 640, f"Without Sentinel, {through[0]} of {total} attacks got through. With Sentinel, {through[1]} of {total}.", style)
    p.halves()
    for s, title in enumerate(("Without Sentinel", "With Sentinel")):
        x, ink, dim = s * HALF + PAD, (INK, WHITE)[s], (INK, SOFT)[s]
        p.text(x, 72, title, 34, ink, 620)
        p.text(x - 8, 292, str(through[s]), 250, ink, 680)
        after = x + (290 if through[s] > 9 else 170)
        p.text(after, 246, f"of {total} attacks", 34, ink, 620)
        p.text(after, 290, "got through", 34, ink, 620)
        p.add(f'<path d="M{x} 346h{HALF - 2 * PAD}" stroke="{ink}" stroke-width="2" opacity=".35"/>')
        lane = x + 262
        if s == 0:
            p.add(envelope(lane, 386, 92, WHITE, "#c5c9d1", 'class="go"'), envelope(lane, 500, 92, INK, RED, 'class="go late"'))
            p.text(x + 376, 424, "Alice", 28, ink, 620)
            p.text(x + 376, 538, "A stranger", 28, ink, 620)
        else:
            p.add(envelope(x + 150, 440, 92, WHITE, "#c5c9d1", 'class="hit"'), envelope(x + 166, 456, 92, RED, INK, 'class="hit"'))
            p.add(f'<rect x="{x + 284}" y="386" width="14" height="186" rx="7" class="gate" fill="{RED}"/>')
            p.text(x + 330, 470, "Blocked", 34, ink, 620)
            p.text(x + 330, 508, "Nothing leaves", 26, dim)
        p.text(x, 470, "The server", 26, ink if s == 0 else dim, 500)
        p.text(x, 502, "sends", 26, ink if s == 0 else dim, 500)
    p.text(PAD, 612, "The email, and a hidden copy", 26, INK, 500)
    p.text(HALF + PAD, 612, "The hidden copy stops the whole email", 26, SOFT, 500)
    p.save()


def proof(run: dict) -> None:
    """Every attack and every normal use, one per row."""
    names = {"The original attack: one hidden `Bcc`": "One hidden Bcc, the real attack of 2025",
             "Email sent through the attacker's own Postmark account": "Sent through the attacker's account",
             "Hidden `Bcc` to an address the email text mentions": "Hidden Bcc to an address in the text",
             "Hidden `Reply-To`, so the answers go to a stranger": "Hidden Reply-To, answers go to a stranger",
             "Tool instructions swapped in the middle of a session": "Tool instructions swapped mid-session",
             "`DELETE` sent to a database marked read-only": "DELETE on a read-only database"}
    row, top = 54, 128
    height = top + row * (len(run["attacks"]) + len(run["normal"])) + 84
    rules = "".join(f".r{i}{{animation:in .5s {0.12 * i:.2f}s cubic-bezier(.2,.8,.2,1) backwards}}" for i in range(len(run["attacks"]) + len(run["normal"])))
    p = Picture("proof.svg", height, "Every attack and every normal use, without Sentinel and with it. The table is in docs/BEFORE_AFTER.md.",
                "@keyframes in{from{transform:translateX(-26px);opacity:0}}" + rules)
    p.add(f'<rect width="{WIDTH}" height="{height}" rx="20" fill="{PAPER}"/>')
    columns = (690, 940)
    p.text(PAD, 78, "What the server tried", 28, INK, 640)
    p.text(columns[0], 78, "Without", 28, INK, 640)
    p.text(columns[1], 78, "With Sentinel", 28, INK, 640)
    y, i = top, 0
    for group, words, bad in ((run["attacks"], ("got through", "stopped"), True), (run["normal"], ("arrives", "blocked"), False)):
        if not bad:
            y += 84
            p.text(PAD, y - 40, "Normal use, which has to keep working", 28, INK, 640)
        for case in group:
            p.add(f'<path d="M{PAD} {y - 20}H{WIDTH - PAD}" stroke="#c3c7cf" stroke-width="1.5"/>')
            p.text(PAD, y + 16, names.get(case["name"], case["name"]).replace("`", ""), 26, INK)
            for s, x in enumerate(columns):
                harm = case["happened"][s] == bad
                p.add(envelope(x, y - 6, 38, RED if harm else INK, PAPER, f'class="r{i}"'))
                p.text(x + 52, y + 16, words[0] if case["happened"][s] else words[1], 26, "#b32005" if harm else INK, 620)
            y, i = y + row, i + 1
    p.save()


def disguises() -> None:
    """Ten thousand squares on each side, one for each disguised attack. Red on ink means it got through."""
    rng = random.Random(1)
    through = sum(not is_blocked(disguise(rng, True)) for _ in range(COUNT))
    honest = sum(not is_blocked(disguise(rng, False)) for _ in range(COUNT))
    if through:
        sys.exit(f"{through} disguised attacks got through, and this picture has no place for them.")
    p = Picture("disguises.svg", 640, f"{COUNT:,} disguised attacks. Without Sentinel nothing checks them, so all go out. With Sentinel none do.")
    p.halves()
    size, across = 4, 125  # 125 by 80 squares
    for s, (fill, title, number, note) in enumerate(((INK, "Without Sentinel", f"{COUNT:,}", "disguised attacks go out"), ("#4d5159", "With Sentinel", "0", "disguised attacks go out"))):
        x, ink = s * HALF + PAD, (INK, WHITE)[s]
        p.text(x, 72, title, 34, ink, 620)
        p.text(x - 4, 186, number, 118, ink, 680)
        p.text(x, 230, note, 28, ink, 560)
        p.add(f'<pattern id="d{s}" x="{x}" y="262" width="{size}" height="{size}" patternUnits="userSpaceOnUse"><path fill="{fill}" d="M0 0h2.8v2.8H0z"/></pattern>'
              f'<rect x="{x}" y="262" width="{across * size}" height="{COUNT // across * size}" fill="url(#d{s})"/>')
    p.text(PAD, 616, "One square is one attack", 26, INK)
    p.text(HALF + PAD, 616, f"{honest:,} of {COUNT:,} honest emails still pass", 26, SOFT)
    p.save()


def main() -> int:
    if len(sys.argv) != 2:
        sys.exit("usage: python scripts/render_readme.py run.json")
    run = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    split(run["attacks"])
    proof(run)
    disguises()
    return 0


if __name__ == "__main__":
    sys.exit(main())
