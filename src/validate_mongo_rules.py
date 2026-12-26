"""
validate_mongo_rules.py - offline check of the MongoDB rule set.

The rule documents in mongo/02_detector.js are the single source of truth for
the MongoDB detector. This script parses them out of that file, applies the
same normalisation that _guard_lib.js applies inside the aggregation pipeline,
and evaluates them against the corpus with Python's regex engine. It exists so
that a syntax error or a weak pattern is caught before the pipeline is run on
a live server, and so that the MongoDB rule set can be compared against the
PL/SQL and Python implementations.

Usage:
    python validate_mongo_rules.py
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
THRESHOLD = 2.5

PCT_PAIRS = [("%20", " "), ("%09", " "), ("%27", "'"), ("%22", '"'),
             ("%3D", "="), ("%3d", "="), ("%3B", ";"), ("%3b", ";"),
             ("%2D", "-"), ("%2d", "-"), ("%28", "("), ("%29", ")"),
             ("%2A", "*"), ("%2a", "*"), ("%2F", "/"), ("%2f", "/"),
             ("%7C", "|"), ("%7c", "|"), ("%23", "#"), ("+", " "),
             ("/**/", " ")]

_RULE = re.compile(
    r'\{\s*rid:\s*"(?P<rid>[^"]+)"\s*,\s*weight:\s*(?P<w>[\d.]+)\s*,'
    r'\s*enabled:\s*(?P<en>true|false)\s*,\s*\n\s*pattern:\s*"(?P<pat>.*?)"\s*\}',
    re.DOTALL)


def load_rules() -> list[dict]:
    src = (ROOT / "mongo" / "02_detector.js").read_text(encoding="utf-8")
    rules = []
    for m in _RULE.finditer(src):
        # the pattern is a JavaScript string literal: decode its escapes
        pat = json.loads('"' + m.group("pat") + '"')
        rules.append({"rid": m.group("rid"), "weight": float(m.group("w")),
                      "enabled": m.group("en") == "true", "pattern": pat})
    return rules


def normalise(payload: str) -> str:
    out = payload
    for f, t in PCT_PAIRS:
        out = out.replace(f, t)
    return out.lower()


def main() -> None:
    rules = [r for r in load_rules() if r["enabled"]]
    print(f"parsed {len(rules)} enabled rules from mongo/02_detector.js")

    compiled = []
    for r in rules:
        try:
            compiled.append((r["rid"], r["weight"],
                             re.compile(r["pattern"], re.IGNORECASE)))
        except re.error as exc:
            print(f"  !! {r['rid']}: INVALID PATTERN -> {exc}")
            raise SystemExit(1)
    print("  all patterns compile")

    df = pd.read_csv(ROOT / "results" / "corpus.csv")
    tp = fp = tn = fn = 0
    fired_counter: dict[str, int] = {}
    wrong: list[tuple[str, str, float, int]] = []

    for payload, label in zip(df["payload"].astype(str), df["label"]):
        norm = normalise(payload)
        score = 0.0
        for rid, w, rx in compiled:
            if rx.search(norm):
                score += w
                fired_counter[rid] = fired_counter.get(rid, 0) + 1
        pred = int(score >= THRESHOLD)
        if label == 1 and pred == 1:
            tp += 1
        elif label == 0 and pred == 1:
            fp += 1
            wrong.append(("FP", payload, score, label))
        elif label == 0 and pred == 0:
            tn += 1
        else:
            fn += 1
            wrong.append(("FN", payload, score, label))

    n = tp + fp + tn + fn
    acc = 100 * (tp + tn) / n
    prec = 100 * tp / max(tp + fp, 1)
    rec = 100 * tp / max(tp + fn, 1)
    f1 = 2 * prec * rec / max(prec + rec, 1e-9)
    fpr = 100 * fp / max(fp + tn, 1)
    print(f"\nMongoDB rule set on {n} corpus samples")
    print(f"  tp={tp} fp={fp} tn={tn} fn={fn}")
    print(f"  accuracy={acc:.2f}  precision={prec:.2f}  recall={rec:.2f}"
          f"  f1={f1:.2f}  fpr={fpr:.2f}")

    print("\nrule firing counts")
    for rid, c in sorted(fired_counter.items(), key=lambda kv: -kv[1]):
        print(f"  {rid:28s} {c:6d}")
    never = [r["rid"] for r in rules if r["rid"] not in fired_counter]
    if never:
        print("  rules that never fired: " + ", ".join(never))

    print("\nfirst 12 misclassified samples")
    for kind, payload, score, _ in wrong[:12]:
        print(f"  {kind} score={score:4.1f} :: {payload[:72]}")


if __name__ == "__main__":
    main()
