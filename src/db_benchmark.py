"""
db_benchmark.py - the database-level experiment.

Measures, on a live Oracle instance and a live MongoDB instance:
  * detection effectiveness computed inside the database
  * end-to-end request latency with and without the guard
  * the cost of writing the audit record
  * storage growth of the evidence store
and writes everything to results/db_results.json.

    pip install oracledb pymongo pandas
    python db_benchmark.py --oracle-dsn localhost:1521/XEPDB1 \
                           --oracle-user sqliguard --oracle-password "Guard#2026" \
                           --mongo-uri mongodb://localhost:27017

Either backend can be skipped with --skip-oracle / --skip-mongo.
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import time
from pathlib import Path

RESULTS = Path(__file__).resolve().parent.parent / "results"
ITER = 2000


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _stats(samples_us: list[float]) -> dict:
    s = sorted(samples_us)
    return {"mean_us": round(statistics.fmean(s), 2),
            "median_us": round(statistics.median(s), 2),
            "p95_us": round(s[int(0.95 * (len(s) - 1))], 2),
            "ops_per_sec": round(1_000_000 / statistics.fmean(s), 0)}


def _time_loop(fn, n: int) -> list[float]:
    out = []
    for _ in range(n):
        t0 = time.perf_counter_ns()
        fn()
        out.append((time.perf_counter_ns() - t0) / 1000.0)
    return out


def _confusion(pairs) -> dict:
    tp = fp = tn = fn = 0
    for label, pred in pairs:
        if label == 1 and pred == 1:
            tp += 1
        elif label == 0 and pred == 1:
            fp += 1
        elif label == 0 and pred == 0:
            tn += 1
        else:
            fn += 1
    n = max(tp + fp + tn + fn, 1)
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "accuracy": round(100 * (tp + tn) / n, 2),
            "precision": round(100 * prec, 2),
            "recall": round(100 * rec, 2),
            "f1": round(100 * 2 * prec * rec / max(prec + rec, 1e-12), 2),
            "fpr": round(100 * fp / max(fp + tn, 1), 2)}


# ---------------------------------------------------------------------------
# Oracle
# ---------------------------------------------------------------------------

def run_oracle(dsn: str, user: str, password: str, iterations: int) -> dict:
    import oracledb

    out: dict = {}
    con = oracledb.connect(user=user, password=password, dsn=dsn)
    cur = con.cursor()
    out["server_version"] = con.version
    print(f"Oracle {con.version} connected")

    # 1. in-database effectiveness over the whole corpus ---------------------
    t0 = time.perf_counter()
    cur.execute("""
        SELECT SUM(CASE WHEN label=1 AND pred=1 THEN 1 ELSE 0 END),
               SUM(CASE WHEN label=0 AND pred=1 THEN 1 ELSE 0 END),
               SUM(CASE WHEN label=0 AND pred=0 THEN 1 ELSE 0 END),
               SUM(CASE WHEN label=1 AND pred=0 THEN 1 ELSE 0 END),
               COUNT(*)
        FROM  (SELECT label, sqli_guard.is_malicious(payload_text) AS pred
               FROM   sg_payload_corpus)""")
    tp, fp, tn, fn, n = cur.fetchone()
    wall = time.perf_counter() - t0
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    out["effectiveness"] = {
        "corpus_size": int(n), "tp": int(tp), "fp": int(fp),
        "tn": int(tn), "fn": int(fn),
        "accuracy": round(100 * (tp + tn) / n, 2),
        "precision": round(100 * prec, 2),
        "recall": round(100 * rec, 2),
        "f1": round(100 * 2 * prec * rec / max(prec + rec, 1e-12), 2),
        "fpr": round(100 * fp / max(fp + tn, 1), 2),
        "scan_wall_s": round(wall, 3),
        "per_row_us": round(wall * 1e6 / n, 2)}
    print("  effectiveness:", out["effectiveness"])

    # 2. per-class flagged rate --------------------------------------------
    cur.execute("""
        SELECT attack_class, label, COUNT(*),
               SUM(sqli_guard.is_malicious(payload_text))
        FROM   sg_payload_corpus GROUP BY attack_class, label
        ORDER  BY label DESC, attack_class""")
    out["per_class"] = [{"attack_class": c, "label": int(l),
                         "samples": int(s), "flagged": int(f),
                         "flagged_pct": round(100 * f / s, 2)}
                        for c, l, s, f in cur.fetchall()]

    # 3. score separation ---------------------------------------------------
    cur.execute("""
        SELECT label, MIN(s), AVG(s), MEDIAN(s), MAX(s)
        FROM   (SELECT label, sqli_guard.score_payload(payload_text) s
                FROM sg_payload_corpus) GROUP BY label ORDER BY label""")
    out["score_separation"] = [
        {"label": int(l), "min": float(mn), "avg": round(float(av), 3),
         "median": float(md), "max": float(mx)}
        for l, mn, av, md, mx in cur.fetchall()]

    # 4. end-to-end latency scenarios --------------------------------------
    benign = "eddie"
    attack = "' OR 1=1 --"
    pwd = "b6589fc6ab0dc82cf12099d1c2d40ab994e8410c"
    v = cur.var(int)

    def s1():
        cur.execute("SELECT COUNT(*) FROM sg_app_user WHERE username=:u "
                    "AND password_hash=:p", u=benign, p=pwd)
        cur.fetchone()

    def s2b():
        cur.execute("SELECT sqli_guard.is_malicious(:p) FROM dual", p=benign)
        cur.fetchone()

    def s2a():
        cur.execute("SELECT sqli_guard.is_malicious(:p) FROM dual", p=attack)
        cur.fetchone()

    def s3():
        cur.execute("BEGIN :r := authenticate_guarded(:u, :p); END;",
                    r=v, u=benign, p=pwd)

    def s4():
        cur.execute("BEGIN :r := sqli_guard.inspect('BENCH', :p); END;",
                    r=v, p=attack)

    for _ in range(200):          # warm-up: parse and cache
        s1(); s2b()

    scen = {"S1_query_only": s1, "S2_guard_only_benign": s2b,
            "S2_guard_only_attack": s2a, "S3_guard_plus_query": s3,
            "S4_guard_query_audit": s4}
    out["latency"] = {}
    for name, fn in scen.items():
        st = _stats(_time_loop(fn, iterations))
        out["latency"][name] = st
        print(f"  {name:24s} mean={st['mean_us']:9.2f}us "
              f"median={st['median_us']:9.2f}us p95={st['p95_us']:9.2f}us")
    base = out["latency"]["S1_query_only"]["mean_us"]
    out["overhead_vs_s1_us"] = {k: round(v["mean_us"] - base, 2)
                                for k, v in out["latency"].items()}
    out["overhead_vs_s1_pct"] = {k: round(100 * (v["mean_us"] - base) / base, 2)
                                 for k, v in out["latency"].items()}

    # 5. storage ------------------------------------------------------------
    cur.execute("""SELECT segment_name, bytes FROM user_segments
                   WHERE segment_name IN
                   ('SG_AUDIT_LOG','SG_PAYLOAD_CORPUS','SG_APP_USER')""")
    out["segment_bytes"] = {s: int(b) for s, b in cur.fetchall()}
    cur.execute("SELECT COUNT(*) FROM sg_audit_log")
    out["audit_rows"] = int(cur.fetchone()[0])
    if out["audit_rows"] and "SG_AUDIT_LOG" in out["segment_bytes"]:
        out["audit_bytes_per_event"] = round(
            out["segment_bytes"]["SG_AUDIT_LOG"] / out["audit_rows"], 1)

    # 6. attack-success demonstration --------------------------------------
    demo = []
    for payload in ["eddie", "' OR 1=1 --", "admin'--",
                    "'; DROP TABLE sg_app_user; --"]:
        row = {"payload": payload}
        for fname in ("authenticate_vulnerable", "authenticate_parameterised",
                      "authenticate_guarded"):
            cur.execute(f"BEGIN :r := {fname}(:u, :p); END;",
                        r=v, u=payload, p="x")
            row[fname] = v.getvalue()
        demo.append(row)
    out["attack_demo"] = demo
    con.commit()
    con.close()
    return out


# ---------------------------------------------------------------------------
# MongoDB
# ---------------------------------------------------------------------------

GUARD_PATTERNS_SOURCE = Path(__file__).resolve().parent.parent / "mongo" / "02_detector.js"
THRESHOLD = 2.5

PCT_PAIRS = [("%20", " "), ("%09", " "), ("%27", "'"), ("%22", '"'),
             ("%3D", "="), ("%3d", "="), ("%3B", ";"), ("%3b", ";"),
             ("%2D", "-"), ("%2d", "-"), ("%28", "("), ("%29", ")"),
             ("%2A", "*"), ("%2a", "*"), ("%2F", "/"), ("%2f", "/"),
             ("%7C", "|"), ("%7c", "|"), ("%23", "#"), ("+", " "),
             ("/**/", " ")]


def _norm_expr(field: str):
    expr = f"${field}"
    for f, t in PCT_PAIRS:
        expr = {"$replaceAll": {"input": expr, "find": f, "replacement": t}}
    return {"$toLower": expr}


def _guard_stages(field: str) -> list:
    return [
        {"$lookup": {"from": "guard_rules",
                     "pipeline": [{"$match": {"enabled": True}}],
                     "as": "_rules"}},
        {"$set": {"norm": _norm_expr(field)}},
        {"$set": {"_hits": {"$filter": {
            "input": "$_rules", "as": "r",
            "cond": {"$regexMatch": {"input": "$norm", "regex": "$$r.pattern",
                                     "options": "i"}}}}}},
        {"$set": {"risk_score": {"$sum": "$_hits.weight"},
                  "fired_rules": "$_hits.rid"}},
        {"$set": {"verdict": {"$cond": [
            {"$gte": ["$risk_score", THRESHOLD]}, 1, 0]}}},
        {"$unset": ["_rules", "_hits"]},
    ]


def run_mongo(uri: str, dbname: str, iterations: int) -> dict:
    from pymongo import MongoClient

    out: dict = {}
    cli = MongoClient(uri)
    db = cli[dbname]
    out["server_version"] = db.command("buildInfo")["version"]
    print(f"MongoDB {out['server_version']} connected")

    if db.guard_rules.count_documents({}) == 0:
        raise SystemExit("guard_rules is empty - run mongo/02_detector.js first")

    # 1. in-database effectiveness -----------------------------------------
    t0 = time.perf_counter()
    rows = list(db.payload_corpus.aggregate(
        _guard_stages("payload") +
        [{"$group": {"_id": {"l": "$label", "v": "$verdict"},
                     "n": {"$sum": 1}}}], allowDiskUse=True))
    wall = time.perf_counter() - t0
    pairs = []
    for r in rows:
        pairs += [(r["_id"]["l"], r["_id"]["v"])] * r["n"]
    n = len(pairs)
    out["effectiveness"] = {**_confusion(pairs), "corpus_size": n,
                            "pipeline_wall_s": round(wall, 3),
                            "per_doc_us": round(wall * 1e6 / max(n, 1), 2)}
    print("  effectiveness:", out["effectiveness"])

    # 2. per-class ----------------------------------------------------------
    out["per_class"] = [
        {"attack_class": r["_id"]["c"], "label": r["_id"]["l"],
         "samples": r["n"], "flagged": r["f"],
         "flagged_pct": round(100 * r["f"] / r["n"], 2)}
        for r in db.payload_corpus.aggregate(
            _guard_stages("payload") +
            [{"$group": {"_id": {"c": "$attack_class", "l": "$label"},
                         "n": {"$sum": 1}, "f": {"$sum": "$verdict"}}},
             {"$sort": {"_id.l": -1, "_id.c": 1}}], allowDiskUse=True)]

    # 3. rule firing frequency ---------------------------------------------
    out["rule_hits"] = [
        {"rule": r["_id"], "hits": r["n"]}
        for r in db.payload_corpus.aggregate(
            [{"$match": {"label": 1}}] + _guard_stages("payload") +
            [{"$unwind": "$fired_rules"},
             {"$group": {"_id": "$fired_rules", "n": {"$sum": 1}}},
             {"$sort": {"n": -1}}], allowDiskUse=True)]

    # 4. latency scenarios --------------------------------------------------
    benign = "eddie"
    attack = "' OR 1=1 --"
    pwd = "b6589fc6ab0dc82cf12099d1c2d40ab994e8410c"

    def m1():
        db.app_user.count_documents({"username": benign, "password_hash": pwd})

    def m2(payload):
        def _f():
            list(db.aggregate([{"$documents": [{"payload": payload}]}]
                              + _guard_stages("payload")
                              + [{"$project": {"verdict": 1}}]))
        return _f

    def m3():
        r = list(db.aggregate([{"$documents": [{"payload": benign}]}]
                              + _guard_stages("payload")
                              + [{"$project": {"verdict": 1}}]))
        if r and r[0]["verdict"] == 0:
            db.app_user.count_documents({"username": benign,
                                         "password_hash": pwd})

    def m4():
        r = list(db.aggregate([{"$documents": [{"payload": attack}]}]
                              + _guard_stages("payload")
                              + [{"$project": {"verdict": 1, "risk_score": 1,
                                               "fired_rules": 1, "norm": 1}}]))[0]
        db.audit_log.insert_one({"event_ts": time.time(), "src_module": "BENCH",
                                 "raw_input": attack, "norm_input": r["norm"],
                                 "risk_score": r["risk_score"],
                                 "features": r["fired_rules"],
                                 "verdict": r["verdict"]})

    for _ in range(100):
        m1()

    it = max(200, iterations // 4)        # the pipeline round trip is heavier
    scen = {"M1_query_only": (m1, iterations),
            "M2_guard_only_benign": (m2(benign), it),
            "M2_guard_only_attack": (m2(attack), it),
            "M3_guard_plus_query": (m3, it),
            "M4_guard_query_audit": (m4, it)}
    out["latency"] = {}
    for name, (fn, k) in scen.items():
        st = _stats(_time_loop(fn, k))
        st["iterations"] = k
        out["latency"][name] = st
        print(f"  {name:24s} mean={st['mean_us']:9.2f}us "
              f"median={st['median_us']:9.2f}us p95={st['p95_us']:9.2f}us")
    base = out["latency"]["M1_query_only"]["mean_us"]
    out["overhead_vs_m1_us"] = {k: round(v["mean_us"] - base, 2)
                                for k, v in out["latency"].items()}

    # 5. insert throughput (write path scalability) ------------------------
    import random
    sizes = [1000, 5000, 10000]
    out["insert_throughput"] = []
    for s in sizes:
        db.bench_tmp.drop()
        docs = [{"payload": f"probe-{random.random()}", "i": i} for i in range(s)]
        t0 = time.perf_counter()
        db.bench_tmp.insert_many(docs, ordered=False)
        dt = time.perf_counter() - t0
        out["insert_throughput"].append(
            {"documents": s, "seconds": round(dt, 4),
             "docs_per_sec": round(s / dt, 0)})
        print(f"  insert {s:6d} docs -> {s / dt:9.0f} docs/s")
    db.bench_tmp.drop()

    # 6. storage ------------------------------------------------------------
    out["collection_stats"] = {}
    for c in ("payload_corpus", "audit_log", "app_user", "guard_rules"):
        try:
            st = db.command("collStats", c)
            out["collection_stats"][c] = {
                "count": st.get("count", 0), "size": st.get("size", 0),
                "storageSize": st.get("storageSize", 0),
                "totalIndexSize": st.get("totalIndexSize", 0)}
        except Exception as exc:                     # collection may not exist
            out["collection_stats"][c] = {"error": str(exc)}
    if out["collection_stats"].get("audit_log", {}).get("count"):
        a = out["collection_stats"]["audit_log"]
        out["audit_bytes_per_event"] = round(a["size"] / a["count"], 1)

    cli.close()
    return out


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--oracle-dsn", default="localhost:1521/XEPDB1")
    ap.add_argument("--oracle-user", default="sqliguard")
    ap.add_argument("--oracle-password", default="Guard#2026")
    ap.add_argument("--mongo-uri", default="mongodb://localhost:27017")
    ap.add_argument("--mongo-db", default="sqliguard")
    ap.add_argument("--iterations", type=int, default=ITER)
    ap.add_argument("--skip-oracle", action="store_true")
    ap.add_argument("--skip-mongo", action="store_true")
    a = ap.parse_args()

    res: dict = {"environment": {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "processor": platform.processor() or "n/a",
        "iterations": a.iterations,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z")}}

    if not a.skip_oracle:
        try:
            res["oracle"] = run_oracle(a.oracle_dsn, a.oracle_user,
                                       a.oracle_password, a.iterations)
        except Exception as exc:
            res["oracle"] = {"error": repr(exc)}
            print("Oracle benchmark failed:", exc)

    if not a.skip_mongo:
        try:
            res["mongodb"] = run_mongo(a.mongo_uri, a.mongo_db, a.iterations)
        except Exception as exc:
            res["mongodb"] = {"error": repr(exc)}
            print("MongoDB benchmark failed:", exc)

    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / "db_results.json"
    path.write_text(json.dumps(res, indent=2, default=str))
    print(f"\nwrote {path}")
    print("Send this file back so the report tables can be filled in.")


if __name__ == "__main__":
    main()
