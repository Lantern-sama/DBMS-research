// ===========================================================================
//  04_nosql_injection.js
//  The document-model counterpart of SQL injection: operator injection.
//  Shows (a) the vulnerable pattern, (b) type-pinning as the structural fix,
//  (c) the guard as the detection layer, and (d) schema validation refusing
//  to persist a tainted value.
//
//  Run with:  mongosh "mongodb://localhost:27017" --file mongo/04_nosql_injection.js
// ===========================================================================

load("mongo/_guard_lib.js");

const db = db.getSiblingDB("sqliguard");
const line = "-".repeat(78);

// The attacker controls the JSON body of a login request. A driver that
// interpolates it straight into the filter passes an operator document where
// the application expected a string.
const attacks = [
  { label: "benign login",            user: "eddie",
    pass: "b6589fc6ab0dc82cf12099d1c2d40ab994e8410c" },
  { label: "operator injection $ne",  user: { $ne: null },  pass: { $ne: null } },
  { label: "operator injection $gt",  user: { $gt: "" },    pass: { $gt: "" } },
  { label: "regex enumeration",       user: { $regex: "^adm" }, pass: { $ne: null } },
  { label: "$expr tautology",         user: "admin",
    pass: { $expr: { $eq: [1, 1] } } }
];

// ---------------------------------------------------------------------------
// (a) VULNERABLE: the filter is built from untrusted values as-is
// ---------------------------------------------------------------------------
function authenticateVulnerable(user, pass) {
  try {
    return db.app_user.countDocuments({ username: user, password_hash: pass });
  } catch (e) {
    return "error: " + e.codeName;
  }
}

// ---------------------------------------------------------------------------
// (b) TYPE-PINNED: the value is coerced to a string, so an operator document
//     can never reach the query planner
// ---------------------------------------------------------------------------
function authenticateTypePinned(user, pass) {
  const u = (typeof user === "string") ? user : null;
  const p = (typeof pass === "string") ? pass : null;
  if (u === null || p === null) { return -1; }   // rejected: wrong type
  return db.app_user.countDocuments({ username: u, password_hash: p });
}

// ---------------------------------------------------------------------------
// (c) GUARDED: type pinning plus the stored rule set, with an audit record
// ---------------------------------------------------------------------------
function inspect(srcModule, value) {
  const text = (typeof value === "string") ? value : JSON.stringify(value);
  const r = db.aggregate([
    { $documents: [{ payload: text }] },
    ...guardStages("payload"),
    { $project: { _id: 0, risk_score: 1, verdict: 1, fired_rules: 1, norm: 1 } }
  ]).toArray()[0];
  db.audit_log.insertOne({
    event_ts: new Date(), src_module: srcModule, raw_input: text,
    norm_input: r.norm, risk_score: r.risk_score,
    features: r.fired_rules, verdict: r.verdict
  });
  return r;
}

function authenticateGuarded(user, pass) {
  for (const v of [user, pass]) {
    if (typeof v !== "string") {
      inspect("MONGO_AUTH", v);
      return -2;                                  // blocked: non-string input
    }
    if (inspect("MONGO_AUTH", v).verdict === 1) {
      return -2;                                  // blocked: payload detected
    }
  }
  return db.app_user.countDocuments({ username: user, password_hash: pass });
}

// ---------------------------------------------------------------------------
// Run the three layers against every payload
// ---------------------------------------------------------------------------
print("documents in app_user = " + db.app_user.countDocuments({}));
print(line);
attacks.forEach(a => {
  print(a.label + "   input=" + JSON.stringify(a.user));
  print("   vulnerable   -> " + authenticateVulnerable(a.user, a.pass));
  print("   type-pinned  -> " + authenticateTypePinned(a.user, a.pass) +
        "   (-1 = rejected, wrong BSON type)");
  print("   guarded      -> " + authenticateGuarded(a.user, a.pass) +
        "   (-2 = blocked by SQLI-Guard)");
  print(line);
});

// ---------------------------------------------------------------------------
// (d) Schema validation: the document model refuses to store the payload
// ---------------------------------------------------------------------------
print("\n== schema-validation integrity test ==");
const writes = [
  { why: "valid document",
    doc: { username: "nurul_a", password_hash: "da39a3ee5e6b4b0d3255bfef95601890afd80709",
           role_code: "USER", email: "nurul@pemsb.test", created_at: new Date() } },
  { why: "username too short",
    doc: { username: "ab", password_hash: "da39a3ee5e6b4b0d3255bfef95601890afd80709",
           role_code: "USER" } },
  { why: "role outside the enum",
    doc: { username: "ahmad_z", password_hash: "da39a3ee5e6b4b0d3255bfef95601890afd80709",
           role_code: "SUPERUSER" } },
  { why: "injection payload in username",
    doc: { username: "' OR 1=1 --", password_hash: "da39a3ee5e6b4b0d3255bfef95601890afd80709",
           role_code: "USER" } },
  { why: "stacked DDL payload in username",
    doc: { username: "'; DROP TABLE sg_app_user; --",
           password_hash: "da39a3ee5e6b4b0d3255bfef95601890afd80709", role_code: "USER" } },
  { why: "undeclared extra field",
    doc: { username: "farah_r", password_hash: "da39a3ee5e6b4b0d3255bfef95601890afd80709",
           role_code: "USER", is_admin: true } }
];

writes.forEach(w => {
  try {
    db.app_user.insertOne(w.doc);
    print("  " + w.why.padEnd(34) + " -> accepted");
    db.app_user.deleteOne({ username: w.doc.username });
  } catch (e) {
    print("  " + w.why.padEnd(34) + " -> rejected (" + e.codeName + ")");
  }
});

// ---------------------------------------------------------------------------
// Audit trail written during this run
// ---------------------------------------------------------------------------
print("\n== audit trail ==");
db.audit_log.aggregate([
  { $group: { _id: { m: "$src_module", v: "$verdict" }, events: { $sum: 1 },
              avg_score: { $avg: "$risk_score" } } },
  { $sort: { "_id.m": 1, "_id.v": -1 } }
]).forEach(d => print("  module=" + d._id.m + " verdict=" + d._id.v +
  " events=" + d.events + " avg_score=" + d.avg_score.toFixed(2)));
