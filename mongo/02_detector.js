// ===========================================================================
//  02_detector.js
//  SQLI-Guard : detection inside MongoDB.
//
//  Design note. The rule set is stored as documents in the guard_rules
//  collection and consumed by an aggregation pipeline through $lookup and
//  $reduce. A new rule is therefore deployed with an insertOne() rather than
//  with a code release - a direct benefit of the schema-flexible document
//  model over a compiled stored program.
//
//  Run with:  mongosh "mongodb://localhost:27017" --file mongo/02_detector.js
// ===========================================================================

load("mongo/_guard_lib.js");      // GUARD_THRESHOLD, normExpr, guardStages

const db = db.getSiblingDB("sqliguard");
const THRESHOLD = GUARD_THRESHOLD;

// ---------------------------------------------------------------------------
// 1. Rule documents
// ---------------------------------------------------------------------------
if (db.getCollectionNames().includes("guard_rules")) { db.guard_rules.drop(); }
db.createCollection("guard_rules");

db.guard_rules.insertMany([
  { rid: "f01a_tautology_equal", weight: 3.0, enabled: true,
    pattern: "(?:\\bor\\b|\\band\\b|\\bxor\\b|\\|\\|)\\s*\\(?\\s*(['\"]?)([a-z0-9]{1,12})\\1\\s*(?:=|<>|!=|\\blike\\b)\\s*(['\"]?)\\2\\3" },
  { rid: "f01b_tautology_numeric", weight: 3.0, enabled: true,
    pattern: "(?:\\bor\\b|\\band\\b|\\|\\|)\\s*\\(?\\s*\\d{1,6}\\s*(?:>=|<=|>|<)\\s*\\d{1,6}" },
  { rid: "f01c_tautology_between", weight: 3.0, enabled: true,
    pattern: "(?:\\bor\\b|\\band\\b|\\|\\|)\\s*\\d{1,6}\\s+between\\s+\\d{1,6}\\s+and\\s+\\d{1,6}" },
  { rid: "f02_union_select", weight: 3.0, enabled: true,
    pattern: "\\bunion\\b[\\s/*!]*(all[\\s/*!]*)?\\bselect\\b" },
  { rid: "f03_stacked_query", weight: 3.0, enabled: true,
    pattern: ";\\s*(drop|delete|update|insert|grant|revoke|shutdown|truncate|alter|exec)\\b" },
  // the comment terminator only counts when SQL punctuation or a SQL keyword
  // appears before it; written without look-around for portability
  { rid: "f04_comment_terminator", weight: 1.5, enabled: true,
    pattern: "(?:['\";=()]|\\b(?:or|and|union|select)\\b)[^\\n]*(?:--|#)[\\s\\-\\w]*$" },
  { rid: "f05_time_delay", weight: 3.0, enabled: true,
    pattern: "(dbms_lock\\.sleep|dbms_session\\.sleep|\\bsleep\\b|pg_sleep|benchmark)\\s*\\(|waitfor\\s+delay" },
  { rid: "f06_blind_probe", weight: 2.5, enabled: true,
    pattern: "\\b(ascii|ord)\\s*\\(\\s*(substr|substring)|\\b(substr|substring|length)\\s*\\(\\s*\\(?\\s*select\\b" },
  { rid: "f07_subselect", weight: 2.0, enabled: true,
    pattern: "\\bselect\\b.{0,60}\\bfrom\\b" },
  { rid: "f08_metadata_object", weight: 2.0, enabled: true,
    pattern: "\\b(all_tables|user_tables|all_tab_columns|all_users|information_schema|v\\$version|pg_catalog|sqlite_master|msysobjects)\\b|\\bfrom\\s+dual\\b" },
  { rid: "f09_error_channel", weight: 3.0, enabled: true,
    pattern: "\\b(utl_inaddr|ctxsys\\.|extractvalue|updatexml|xmltype)|@@version|convert\\s*\\(\\s*int" },
  { rid: "f10_ddl_dml", weight: 3.0, enabled: true,
    pattern: "\\bdrop\\s+(table|database)\\b|\\bdelete\\s+from\\b|\\bupdate\\s+\\w+\\s+set\\b|\\binsert\\s+into\\b|\\bgrant\\s+\\w+\\s+to\\b|\\btruncate\\s+table\\b|\\bshutdown\\b" },
  { rid: "f11_quote_break", weight: 2.0, enabled: true,
    pattern: "['\"]\\s*(\\bor\\b|\\band\\b|\\bunion\\b|;|--|\\)|\\|\\|)" },
  { rid: "f12_encoding_evasion", weight: 1.5, enabled: true,
    pattern: "%(27|22|3d|3b|20|09|2d)|\\b0x[0-9a-f]{2,}\\b|\\bchr\\s*\\(" },
  { rid: "f13_nosql_operator", weight: 3.0, enabled: true,
    pattern: "\\$(ne|gte|gt|lte|lt|regex|where|expr|function|in|nin|or|and|comment)\\b" },
  { rid: "f14_credential_bypass", weight: 2.0, enabled: true,
    pattern: "\\b(admin|administrator|root|sa)\\s*['\"]" },
  { rid: "f15_order_by_probe", weight: 2.0, enabled: true,
    pattern: "\\border\\s+by\\s+(\\d+|['\"])" },
  { rid: "f16_having_probe", weight: 2.0, enabled: true,
    pattern: "\\bhaving\\b\\s*\\d+\\s*(=|<|>)" },
  // three or more SQL keywords in the same input
  { rid: "f17_keyword_density", weight: 1.5, enabled: true,
    pattern: "\\b(?:select|union|insert|update|delete|drop|from|where|having|exec|substr|concat|cast|convert|truncate|alter|grant)\\b[^\\n]*\\b(?:select|union|insert|update|delete|drop|from|where|having|exec|substr|concat|cast|convert|truncate|alter|grant)\\b[^\\n]*\\b(?:select|union|insert|update|delete|drop|from|where|having|exec|substr|concat|cast|convert|truncate|alter|grant)\\b" }
]);
db.guard_rules.createIndex({ rid: 1 }, { unique: true });

// ---------------------------------------------------------------------------
// 4. Smoke test
// ---------------------------------------------------------------------------
const probes = [
  "' OR 1=1 --",
  "admin'/**/OR/**/ 1=1 --",
  "-1 UNION ALL SELECT NULL, NULL FROM all_tables --",
  "1'; DROP TABLE sg_app_user; --",
  "1' AND DBMS_LOCK.SLEEP(5) --",
  "%27%20OR%201%3D1%20--",
  '{"$ne": null}',
  '{"$where": "this.password.length > 0"}',
  "Michael O'Brien",
  "wireless mouse",
  "21/07/1998"
];

const out = db.aggregate([
  { $documents: probes.map(p => ({ payload: p })) },
  ...guardStages("payload"),
  { $project: { payload: 1, risk_score: 1, verdict: 1, fired_rules: 1 } }
]).toArray();

print("threshold = " + THRESHOLD);
print("rules     = " + db.guard_rules.countDocuments({ enabled: true }));
print("-".repeat(96));
out.forEach(d => {
  print(d.payload.substring(0, 44).padEnd(46) +
        " score=" + String(d.risk_score).padStart(5) +
        "  verdict=" + d.verdict +
        "  [" + d.fired_rules.join(",").substring(0, 40) + "]");
});
