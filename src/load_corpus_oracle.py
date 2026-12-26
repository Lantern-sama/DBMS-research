"""
load_corpus_oracle.py - load results/corpus.csv into Oracle SG_PAYLOAD_CORPUS.

    pip install oracledb pandas
    python load_corpus_oracle.py --dsn localhost:1521/XEPDB1 \
                                 --user sqliguard --password "Guard#2026"
"""

from __future__ import annotations

import argparse
from pathlib import Path

import oracledb
import pandas as pd

RESULTS = Path(__file__).resolve().parent.parent / "results"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dsn", default="localhost:1521/XEPDB1")
    ap.add_argument("--user", default="sqliguard")
    ap.add_argument("--password", default="Guard#2026")
    ap.add_argument("--csv", default=str(RESULTS / "corpus.csv"))
    a = ap.parse_args()

    df = pd.read_csv(a.csv)
    rows = [(str(p)[:1000], int(l), str(c)[:32])
            for p, l, c in zip(df["payload"], df["label"], df["attack_class"])]

    with oracledb.connect(user=a.user, password=a.password, dsn=a.dsn) as con:
        cur = con.cursor()
        cur.execute("DELETE FROM sg_payload_corpus")
        cur.executemany(
            "INSERT INTO sg_payload_corpus (payload_text, label, attack_class) "
            "VALUES (:1, :2, :3)", rows, batcherrors=False)
        con.commit()
        cur.execute("SELECT COUNT(*), SUM(label) FROM sg_payload_corpus")
        n, mal = cur.fetchone()
        print(f"Oracle: loaded {n} rows ({int(mal)} malicious / {n - int(mal)} benign)")
        print(f"server version: {con.version}")


if __name__ == "__main__":
    main()
