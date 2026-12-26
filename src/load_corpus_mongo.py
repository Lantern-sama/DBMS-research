"""
load_corpus_mongo.py - load results/corpus.csv into the MongoDB
sqliguard.payload_corpus collection.

    pip install pymongo pandas
    python load_corpus_mongo.py --uri mongodb://localhost:27017
"""

from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd
from pymongo import MongoClient

RESULTS = Path(__file__).resolve().parent.parent / "results"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--uri", default="mongodb://localhost:27017")
    ap.add_argument("--db", default="sqliguard")
    ap.add_argument("--csv", default=str(RESULTS / "corpus.csv"))
    a = ap.parse_args()

    df = pd.read_csv(a.csv)
    docs = [{"payload": str(p)[:1000], "label": int(l), "attack_class": str(c)}
            for p, l, c in zip(df["payload"], df["label"], df["attack_class"])]

    cli = MongoClient(a.uri)
    db = cli[a.db]
    db.payload_corpus.delete_many({})
    db.payload_corpus.insert_many(docs, ordered=False)
    n = db.payload_corpus.count_documents({})
    mal = db.payload_corpus.count_documents({"label": 1})
    print(f"MongoDB: loaded {n} documents ({mal} malicious / {n - mal} benign)")
    print(f"server version: {db.command('buildInfo')['version']}")


if __name__ == "__main__":
    main()
