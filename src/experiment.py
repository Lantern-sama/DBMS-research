"""
experiment.py - Detection-effectiveness and detector-latency experiment.

This is the database-independent part of the evaluation: it measures how well
each detector separates malicious from benign input, and how long one
detection decision takes. It is fully deterministic (fixed seeds), so the
numbers reproduce exactly on any machine.

Outputs (written to ../results/):
    corpus.csv                generated corpus
    metrics_detection.csv     per-detector effectiveness
    metrics_latency.csv       per-detector latency
    metrics_per_class.csv     per-attack-class recall of the proposed method
    threshold_sweep.csv       F1 against decision threshold (training split)
    scalability.csv           throughput against corpus size
    experiment_results.json   everything above, machine readable
"""

from __future__ import annotations

import json
import platform
import statistics
import sys
import time
from pathlib import Path

import pandas as pd
from sklearn.model_selection import train_test_split

import corpus as corpus_mod
from detectors import (BlacklistBaseline, MlBaseline, RegexBaseline, SqliGuard)

RESULTS = Path(__file__).resolve().parent.parent / "results"
SEED = 42


# ---------------------------------------------------------------------------
# metric helpers
# ---------------------------------------------------------------------------

def confusion(y_true, y_pred) -> dict:
    tp = fp = tn = fn = 0
    for t, p in zip(y_true, y_pred):
        if t == 1 and p == 1:
            tp += 1
        elif t == 0 and p == 1:
            fp += 1
        elif t == 0 and p == 0:
            tn += 1
        else:
            fn += 1
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn}


def metrics(y_true, y_pred) -> dict:
    c = confusion(y_true, y_pred)
    tp, fp, tn, fn = c["tp"], c["fp"], c["tn"], c["fn"]
    acc = (tp + tn) / max(tp + tn + fp + fn, 1)
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = 2 * prec * rec / max(prec + rec, 1e-12)
    fpr = fp / max(fp + tn, 1)
    return {**c,
            "accuracy": round(100 * acc, 2),
            "precision": round(100 * prec, 2),
            "recall": round(100 * rec, 2),
            "f1": round(100 * f1, 2),
            "fpr": round(100 * fpr, 2)}


def timed_predict(detector, payloads, repeats: int = 1):
    """Return (predictions, per-call latency statistics in microseconds)."""
    lat = []
    preds = []
    for p in payloads:
        best = None
        for _ in range(repeats):
            t0 = time.perf_counter_ns()
            v = detector.predict(p)
            dt = time.perf_counter_ns() - t0
            best = dt if best is None else min(best, dt)
        preds.append(v)
        lat.append(best / 1000.0)
    lat_sorted = sorted(lat)
    stats = {
        "mean_us": round(statistics.fmean(lat), 2),
        "median_us": round(statistics.median(lat), 2),
        "p95_us": round(lat_sorted[int(0.95 * (len(lat_sorted) - 1))], 2),
        "max_us": round(max(lat), 2),
        "throughput_per_sec": round(1_000_000 / statistics.fmean(lat), 0),
    }
    return preds, stats


# ---------------------------------------------------------------------------
# main experiment
# ---------------------------------------------------------------------------

def main(size: int = 6000) -> dict:
    RESULTS.mkdir(parents=True, exist_ok=True)

    # 1. corpus -------------------------------------------------------------
    samples = corpus_mod.generate(size, seed=SEED)
    corpus_mod.write_csv(samples, RESULTS / "corpus.csv")
    X = [s.payload for s in samples]
    y = [s.label for s in samples]
    cls = [s.attack_class for s in samples]

    Xtr, Xte, ytr, yte, _, cte = train_test_split(
        X, y, cls, test_size=0.30, random_state=SEED, stratify=y)
    print(f"corpus: {len(X)} samples -> train {len(Xtr)} / test {len(Xte)}")

    # 2. threshold tuning for the proposed detector (training split only) ---
    guard = SqliGuard()
    train_scores = []
    for p, t in zip(Xtr, ytr):
        if not SqliGuard._stage1_suspicious(p):
            train_scores.append((0.0, t))
        else:
            train_scores.append((guard.score(p)[0], t))

    sweep_rows = []
    best = (None, -1.0)
    thr = 0.5
    while thr <= 10.01:
        pred = [1 if s >= thr else 0 for s, _ in train_scores]
        m = metrics([t for _, t in train_scores], pred)
        sweep_rows.append({"threshold": round(thr, 2), **m})
        if m["f1"] > best[1]:
            best = (thr, m["f1"])
        thr += 0.5
    pd.DataFrame(sweep_rows).to_csv(RESULTS / "threshold_sweep.csv", index=False)
    guard.threshold = best[0]
    print(f"tuned threshold = {guard.threshold} (train F1 = {best[1]}%)")

    # 3. detectors ----------------------------------------------------------
    ml = MlBaseline().fit(Xtr, ytr)
    detectors = {
        "SQLI-Guard (proposed)": guard,
        "Single-layer regex [7]": RegexBaseline(),
        "Keyword blacklist": BlacklistBaseline(),
        "ML char n-gram [11],[13]": ml,
    }

    det_rows, lat_rows, preds_by_det = [], [], {}
    for name, det in detectors.items():
        preds, lat = timed_predict(det, Xte, repeats=3)
        preds_by_det[name] = preds
        m = metrics(yte, preds)
        det_rows.append({"detector": name, **m})
        lat_rows.append({"detector": name, **lat})
        print(f"{name:28s} acc={m['accuracy']:6.2f} prec={m['precision']:6.2f} "
              f"rec={m['recall']:6.2f} f1={m['f1']:6.2f} fpr={m['fpr']:5.2f} "
              f"median={lat['median_us']:7.2f}us")

    pd.DataFrame(det_rows).to_csv(RESULTS / "metrics_detection.csv", index=False)
    pd.DataFrame(lat_rows).to_csv(RESULTS / "metrics_latency.csv", index=False)

    # 4. per-attack-class recall -------------------------------------------
    per_class = {}
    for name, preds in preds_by_det.items():
        for c, t, p in zip(cte, yte, preds):
            if t != 1:
                continue
            d = per_class.setdefault(c, {})
            e = d.setdefault(name, [0, 0])
            e[1] += 1
            e[0] += int(p == 1)
    rows = []
    for c, d in sorted(per_class.items()):
        row = {"attack_class": c, "test_samples": d[list(detectors)[0]][1]}
        for name in detectors:
            hit, tot = d[name]
            row[name] = round(100 * hit / max(tot, 1), 2)
        rows.append(row)
    pd.DataFrame(rows).to_csv(RESULTS / "metrics_per_class.csv", index=False)

    # 5. false positives of the proposed detector (for the discussion) ------
    fp_examples = [p for p, t, pr in zip(Xte, yte, preds_by_det["SQLI-Guard (proposed)"])
                   if t == 0 and pr == 1][:15]
    fn_examples = [p for p, t, pr in zip(Xte, yte, preds_by_det["SQLI-Guard (proposed)"])
                   if t == 1 and pr == 0][:15]

    # 6. stage-1 short-circuit rate ----------------------------------------
    s1 = sum(0 if SqliGuard._stage1_suspicious(p) else 1 for p in Xte)
    stage1_rate = round(100 * s1 / len(Xte), 2)
    s1_benign = sum(1 for p, t in zip(Xte, yte)
                    if t == 0 and not SqliGuard._stage1_suspicious(p))
    n_benign = sum(1 for t in yte if t == 0)
    print(f"stage-1 short-circuit: {stage1_rate}% of all test inputs, "
          f"{round(100 * s1_benign / n_benign, 2)}% of benign inputs")

    # 6b. zero-day generalisation test -------------------------------------
    # One attack family at a time is removed from the training data entirely;
    # the detectors are then asked to recognise that unseen family. This
    # simulates a previously unseen attack variant.
    zd_rows = []
    families = sorted({c for c, t in zip(cls, y) if t == 1})
    for fam in families:
        tr_idx = [i for i in range(len(X))
                  if not (y[i] == 1 and cls[i] == fam)]
        te_idx = [i for i in range(len(X)) if y[i] == 1 and cls[i] == fam]
        if len(te_idx) < 20:
            continue
        ml_zd = MlBaseline().fit([X[i] for i in tr_idx], [y[i] for i in tr_idx])
        ml_rec = 100 * sum(int(v == 1) for v in
                           ml_zd.predict_many([X[i] for i in te_idx])) / len(te_idx)
        g_rec = 100 * sum(guard.predict(X[i]) for i in te_idx) / len(te_idx)
        rx = RegexBaseline()
        r_rec = 100 * sum(rx.predict(X[i]) for i in te_idx) / len(te_idx)
        zd_rows.append({"held_out_family": fam, "samples": len(te_idx),
                        "guard_recall": round(g_rec, 2),
                        "regex_recall": round(r_rec, 2),
                        "ml_recall": round(ml_rec, 2)})
        print(f"  zero-day {fam:16s} n={len(te_idx):4d} "
              f"guard={g_rec:6.2f} regex={r_rec:6.2f} ml={ml_rec:6.2f}")
    pd.DataFrame(zd_rows).to_csv(RESULTS / "metrics_zero_day.csv", index=False)

    # 7. scalability sweep --------------------------------------------------
    scal_rows = []
    for n in (1000, 5000, 10000, 25000, 50000):
        smp = corpus_mod.generate(n, seed=SEED + 1)
        pay = [s.payload for s in smp]
        t0 = time.perf_counter()
        for p in pay:
            guard.predict(p)
        dt_guard = time.perf_counter() - t0
        t0 = time.perf_counter()
        ml.predict_many(pay)
        dt_ml = time.perf_counter() - t0
        scal_rows.append({
            "corpus_size": n,
            "guard_total_s": round(dt_guard, 4),
            "guard_qps": round(n / dt_guard, 0),
            "ml_batch_total_s": round(dt_ml, 4),
            "ml_batch_qps": round(n / dt_ml, 0),
        })
        print(f"  n={n:6d} guard {n / dt_guard:9.0f} qps | "
              f"ml(batch) {n / dt_ml:9.0f} qps")
    pd.DataFrame(scal_rows).to_csv(RESULTS / "scalability.csv", index=False)

    out = {
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "processor": platform.processor() or "n/a",
            "note": "detector-level experiment; database-level experiment is "
                    "run separately by db_benchmark.py",
        },
        "corpus": {
            "size": len(X), "train": len(Xtr), "test": len(Xte),
            "malicious": int(sum(y)), "benign": int(len(y) - sum(y)),
            "seed": SEED,
        },
        "tuned_threshold": guard.threshold,
        "threshold_sweep_best_train_f1": best[1],
        "detection": det_rows,
        "latency": lat_rows,
        "per_class_recall": rows,
        "stage1_short_circuit_pct_all": stage1_rate,
        "stage1_short_circuit_pct_benign": round(100 * s1_benign / n_benign, 2),
        "zero_day": zd_rows,
        "scalability": scal_rows,
        "false_positive_examples": fp_examples,
        "false_negative_examples": fn_examples,
    }
    (RESULTS / "experiment_results.json").write_text(json.dumps(out, indent=2))
    print(f"\nwrote results to {RESULTS}")
    return out


if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 6000
    main(n)
