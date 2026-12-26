// ===========================================================================
//  03_evaluate.js
//  In-database evaluation and analytics, computed entirely by the aggregation
//  framework: confusion matrix, per-class recall, score separation, and the
//  misclassified documents.
//
//  Prerequisite: the corpus has been loaded (python src/load_corpus_mongo.py)
//  and 02_detector.js has created guard_rules.
//
//  Run with:  mongosh "mongodb://localhost:27017" --file mongo/03_evaluate.js
// ===========================================================================

load("mongo/_guard_lib.js");

const db = db.getSiblingDB("sqliguard");
const n  = db.payload_corpus.countDocuments({});
print("corpus documents : " + n);
if (n === 0) {
  print("corpus is empty - run: python src/load_corpus_mongo.py");
  quit(1);
}

// ---------------------------------------------------------------------------
// 1. Confusion matrix and effectiveness metrics
// ---------------------------------------------------------------------------
const t0 = Date.now();
const cm = db.payload_corpus.aggregate([
  ...guardStages("payload"),
  { $group: {
      _id: null,
      tp: { $sum: { $cond: [{ $and: [{ $eq: ["$label", 1] }, { $eq: ["$verdict", 1] }] }, 1, 0] } },
      fp: { $sum: { $cond: [{ $and: [{ $eq: ["$label", 0] }, { $eq: ["$verdict", 1] }] }, 1, 0] } },
      tn: { $sum: { $cond: [{ $and: [{ $eq: ["$label", 0] }, { $eq: ["$verdict", 0] }] }, 1, 0] } },
      fn: { $sum: { $cond: [{ $and: [{ $eq: ["$label", 1] }, { $eq: ["$verdict", 0] }] }, 1, 0] } }
  } },
  { $set: {
      accuracy:  { $multiply: [100, { $divide: [{ $add: ["$tp", "$tn"] },
                                                { $add: ["$tp", "$tn", "$fp", "$fn"] }] }] },
      precision: { $multiply: [100, { $cond: [{ $eq: [{ $add: ["$tp", "$fp"] }, 0] }, 0,
                                              { $divide: ["$tp", { $add: ["$tp", "$fp"] }] }] }] },
      recall:    { $multiply: [100, { $cond: [{ $eq: [{ $add: ["$tp", "$fn"] }, 0] }, 0,
                                              { $divide: ["$tp", { $add: ["$tp", "$fn"] }] }] }] },
      fpr:       { $multiply: [100, { $cond: [{ $eq: [{ $add: ["$fp", "$tn"] }, 0] }, 0,
                                              { $divide: ["$fp", { $add: ["$fp", "$tn"] }] }] }] }
  } },
  { $set: { f1: { $multiply: [100, { $divide: [{ $multiply: [2, "$tp"] },
                 { $add: [{ $multiply: [2, "$tp"] }, "$fp", "$fn"] }] }] } } },
  { $project: { _id: 0, tp: 1, fp: 1, tn: 1, fn: 1,
                accuracy: { $round: ["$accuracy", 3] },
                precision: { $round: ["$precision", 3] },
                recall: { $round: ["$recall", 3] },
                f1: { $round: ["$f1", 3] },
                fpr: { $round: ["$fpr", 3] } } }
]).toArray()[0];
const elapsed_ms = Date.now() - t0;

print("\n== effectiveness (MongoDB aggregation detector) ==");
printjson(cm);
print("pipeline wall time       : " + elapsed_ms + " ms for " + n + " documents");
print("per-document pipeline cost: " + (elapsed_ms * 1000 / n).toFixed(2) + " us");

db.eval_result.insertOne({
  run_ts: new Date(), detector: "SQLI-Guard MongoDB aggregation",
  engine: db.version(), corpus_size: n, threshold: GUARD_THRESHOLD,
  metrics: cm, pipeline_ms: elapsed_ms,
  per_doc_us: Number((elapsed_ms * 1000 / n).toFixed(3))
});

// ---------------------------------------------------------------------------
// 2. Recall per attack class / false positives per benign input kind
// ---------------------------------------------------------------------------
print("\n== flagged rate by class ==");
db.payload_corpus.aggregate([
  ...guardStages("payload"),
  { $group: { _id: { cls: "$attack_class", label: "$label" },
              samples: { $sum: 1 }, flagged: { $sum: "$verdict" } } },
  { $set: { flagged_pct: { $round: [{ $multiply: [100,
              { $divide: ["$flagged", "$samples"] }] }, 2] } } },
  { $sort: { "_id.label": -1, "_id.cls": 1 } }
]).forEach(d => print("  " + String(d._id.label) + "  " +
  d._id.cls.padEnd(16) + " n=" + String(d.samples).padStart(5) +
  "  flagged=" + String(d.flagged).padStart(5) +
  "  (" + d.flagged_pct + "%)"));

// ---------------------------------------------------------------------------
// 3. Score separation between the two classes
// ---------------------------------------------------------------------------
print("\n== risk-score distribution ==");
db.payload_corpus.aggregate([
  ...guardStages("payload"),
  { $group: { _id: "$label", min: { $min: "$risk_score" },
              avg: { $avg: "$risk_score" }, max: { $max: "$risk_score" },
              p50: { $median: { input: "$risk_score", method: "approximate" } } } },
  { $sort: { _id: 1 } }
]).forEach(d => print("  label=" + d._id + " min=" + d.min +
  " avg=" + d.avg.toFixed(2) + " median=" + d.p50 + " max=" + d.max));

// ---------------------------------------------------------------------------
// 4. Which rules carry the detection
// ---------------------------------------------------------------------------
print("\n== rule firing frequency on malicious documents ==");
db.payload_corpus.aggregate([
  { $match: { label: 1 } },
  ...guardStages("payload"),
  { $unwind: "$fired_rules" },
  { $group: { _id: "$fired_rules", hits: { $sum: 1 } } },
  { $sort: { hits: -1 } }
]).forEach(d => print("  " + d._id.padEnd(26) + String(d.hits).padStart(6)));

// ---------------------------------------------------------------------------
// 5. Misclassified documents
// ---------------------------------------------------------------------------
print("\n== misclassified documents ==");
db.payload_corpus.aggregate([
  ...guardStages("payload"),
  { $match: { $expr: { $ne: ["$label", "$verdict"] } } },
  { $project: { _id: 0, kind: { $cond: [{ $eq: ["$label", 0] },
                                        "FALSE POSITIVE", "FALSE NEGATIVE"] },
                attack_class: 1, payload: 1, risk_score: 1, fired_rules: 1 } },
  { $sort: { kind: 1, risk_score: -1 } },
  { $limit: 40 }
]).forEach(d => print("  " + d.kind + " [" + d.attack_class + "] score=" +
  d.risk_score + " :: " + d.payload.substring(0, 70)));

// ---------------------------------------------------------------------------
// 6. Storage footprint of the document layer
// ---------------------------------------------------------------------------
print("\n== collection storage ==");
["payload_corpus", "audit_log", "app_user", "guard_rules"].forEach(c => {
  const s = db[c].stats();
  print("  " + c.padEnd(16) + " docs=" + String(s.count).padStart(7) +
        "  size=" + (s.size / 1024).toFixed(1) + " KB" +
        "  storage=" + (s.storageSize / 1024).toFixed(1) + " KB" +
        "  indexes=" + (s.totalIndexSize / 1024).toFixed(1) + " KB");
});
