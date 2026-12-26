# SQLI-Guard

A two-stage in-database detection layer for SQL and NoSQL injection,
implemented in **Oracle PL/SQL** and **MongoDB**, with a Python reference
implementation and benchmark harness.

Supporting code for the SEG2102 Database Management Systems final assessment.

---

## 1. What is here

```
sql/     Oracle layer
  01_schema.sql              schema, roles, tables, auditor view, seed data
  02_sqli_guard_pkg.sql      SQLI_GUARD PL/SQL package (the detector) + smoke test
  03_vulnerable_vs_guarded.sql   vulnerable / parameterised / guarded login demo
  04_access_control.sql      least-privilege roles and the access-control matrix
  05_integrity.sql           constraints + write-blocking trigger + integrity tests
  06_benchmark.sql           in-database latency benchmark (4 scenarios)
  07_evaluate_corpus.sql     in-database confusion matrix over the loaded corpus

mongo/   MongoDB layer
  _guard_lib.js              shared normalisation + detection pipeline stages
  01_setup.js                collections, JSON-Schema validators, indexes, RBAC roles
  02_detector.js             guard_rules documents + aggregation detector + smoke test
  03_evaluate.js             in-database confusion matrix, per-class rates, analytics
  04_nosql_injection.js      operator-injection demo: vulnerable / type-pinned / guarded

src/     Python
  corpus.py                  seeded labelled corpus generator
  detectors.py               reference detector + the three baselines
  experiment.py              detection, latency, zero-day and scalability experiments
  validate_mongo_rules.py    offline check of the MongoDB rule documents
  load_corpus_oracle.py      load corpus.csv into Oracle
  load_corpus_mongo.py       load corpus.csv into MongoDB
  db_benchmark.py            live Oracle + MongoDB benchmark -> results/db_results.json
  make_figures.py            every figure in the report, 300 DPI
  report_text.py             report prose
  build_report.py            assembles the IEEE-format .docx from the result files

results/   generated data and metrics (CSV + JSON)
figures/   generated figures (PNG, 300 DPI)
```

---

## 2. Reproduce the detector-level results (no database needed)

```bash
pip install numpy pandas scikit-learn matplotlib
cd src
python corpus.py --size 6000 --out ../results/corpus.csv
python experiment.py 6000
python validate_mongo_rules.py
python make_figures.py
```

Everything is seeded, so the confusion matrices reproduce exactly; only the
timing figures vary with the machine.

---

## 3. Oracle setup

### 3.1 Get a server

Easiest options, in order of effort:

| Option | Command / link |
|---|---|
| Docker (recommended) | `docker run -d --name oracle-free -p 1521:1521 -e ORACLE_PASSWORD=Oracle123 gvenzl/oracle-free:23-slim` |
| Oracle Database 23ai Free | download the installer from oracle.com and install locally |
| Oracle Cloud Always Free | create an Autonomous Database; use the browser SQL worksheet, no install |

With the Docker image the service name is `FREEPDB1`; with a local XE install
it is `XEPDB1`. Substitute it everywhere below.

### 3.2 Create the schema and the package

Connect as a privileged user (`SYSTEM`) to the pluggable database and run:

```sql
@sql/01_schema.sql
```

Then connect as `sqliguard/"Guard#2026"@localhost:1521/FREEPDB1` and run, in
order:

```sql
@sql/02_sqli_guard_pkg.sql     -- take screenshot: package compiles + smoke test
@sql/03_vulnerable_vs_guarded.sql   -- take screenshot: attack demo
@sql/04_access_control.sql
@sql/05_integrity.sql          -- take screenshot: integrity test matrix
```

For `04_access_control.sql`, sections 3 and 4 are commented out: uncomment
them, create `sg_webapp` and `sg_auditor` as `SYSTEM`, then log in as each and
run the verification queries. Screenshot both outcomes.

### 3.3 Load the corpus and evaluate in the database

```bash
pip install oracledb
python src/load_corpus_oracle.py --dsn localhost:1521/FREEPDB1 \
       --user sqliguard --password "Guard#2026"
```

```sql
@sql/07_evaluate_corpus.sql
@sql/06_benchmark.sql
```

> `07_evaluate_corpus.sql` calls a PL/SQL function 6,000 times from SQL, so it
> takes a minute or two. That is expected.

---

## 4. MongoDB setup

### 4.1 Get a server

| Option | Command / link |
|---|---|
| Docker (recommended) | `docker run -d --name mongo -p 27017:27017 mongo:7` |
| MongoDB Community | install locally from mongodb.com and start `mongod` |
| MongoDB Atlas | create a free M0 cluster, use its connection string |

Install `mongosh` as well (it ships with the Community server; for Atlas,
download it separately).

### 4.2 Create collections, rules and load the corpus

Run these **from the repository root**, because the scripts `load()` a shared
library by relative path:

```bash
mongosh "mongodb://localhost:27017" --file mongo/01_setup.js
mongosh "mongodb://localhost:27017" --file mongo/02_detector.js   # screenshot
pip install pymongo
python src/load_corpus_mongo.py --uri mongodb://localhost:27017
mongosh "mongodb://localhost:27017" --file mongo/03_evaluate.js   # screenshot
mongosh "mongodb://localhost:27017" --file mongo/04_nosql_injection.js  # screenshot
```

For Atlas, replace the URI with your connection string in quotes.

---

## 5. The database benchmark

With both servers up and the corpus loaded in both:

```bash
python src/db_benchmark.py \
  --oracle-dsn localhost:1521/FREEPDB1 \
  --oracle-user sqliguard --oracle-password "Guard#2026" \
  --mongo-uri mongodb://localhost:27017
```

This writes `results/db_results.json`, which contains the in-database
effectiveness, the five latency scenarios per engine, insert throughput,
storage statistics and both server versions. Take a screenshot of the console
output.

Either backend can be skipped with `--skip-oracle` / `--skip-mongo`.

---

## 6. Rebuild the report

```bash
pip install python-docx
cd src
python make_figures.py     # picks up db_results.json if present
python build_report.py
```

The tables in the report are filled from the files in `results/`, so once
`db_results.json` exists, Table VI is populated automatically on the next
build.

---

## 7. Screenshots needed for the report

| Report figure | Source |
|---|---|
| Fig. 3 | `sql/02_sqli_guard_pkg.sql` — package compiles, smoke test output |
| Fig. 4 | `sql/03_vulnerable_vs_guarded.sql` — attack demo + audit rows |
| Fig. 5 | `sql/04_access_control.sql` + `sql/05_integrity.sql` — access matrix and integrity tests |
| Fig. 6 | `mongo/02_detector.js` — guard_rules collection and smoke test |
| Fig. 7 | `mongo/03_evaluate.js` + `mongo/04_nosql_injection.js` |
| Fig. 8 | `src/db_benchmark.py` — console output |

Paste each into the bordered box with the matching caption in the .docx.

---

## 8. Credentials used in the scripts

These are throwaway values for a local lab instance. Change them before using
any of this outside a disposable environment.

| Account | Password | Purpose |
|---|---|---|
| `sqliguard` | `Guard#2026` | schema owner |
| `sg_webapp` | `WebApp#2026` | least-privilege application account |
| `sg_auditor` | `Audit#2026` | read-only auditor account |
