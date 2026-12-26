// ===========================================================================
//  01_setup.js
//  SQLI-Guard : MongoDB document layer
//  Run with:  mongosh "mongodb://localhost:27017" --file mongo/01_setup.js
//  Tested target: MongoDB Community 7.x / 8.x
// ===========================================================================

const db = db.getSiblingDB("sqliguard");

// ---------------------------------------------------------------------------
// 1. Clean slate (comment out when you want to keep existing data)
// ---------------------------------------------------------------------------
["app_user", "payload_corpus", "audit_log", "eval_result"].forEach(c => {
  if (db.getCollectionNames().includes(c)) { db[c].drop(); }
});

// ---------------------------------------------------------------------------
// 2. app_user - schema validation is the document-model analogue of the
//    relational CHECK / UNIQUE constraints. The username pattern refuses the
//    punctuation that an injection payload needs, so a tainted value cannot
//    be persisted even if the application layer forgets to check.
// ---------------------------------------------------------------------------
db.createCollection("app_user", {
  validator: {
    $jsonSchema: {
      bsonType: "object",
      required: ["username", "password_hash", "role_code"],
      additionalProperties: false,
      properties: {
        _id:           {},
        username: {
          bsonType: "string",
          minLength: 3,
          maxLength: 64,
          pattern: "^[A-Za-z0-9_.'\\- ]+$",
          description: "letters, digits, underscore, dot, apostrophe, hyphen, space"
        },
        password_hash: { bsonType: "string", minLength: 40, maxLength: 128 },
        role_code:     { enum: ["USER", "STAFF", "ADMIN"] },
        email:         { bsonType: ["string", "null"],
                         pattern: "^[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}$" },
        created_at:    { bsonType: ["date", "null"] }
      }
    }
  },
  validationLevel: "strict",
  validationAction: "error"
});
db.app_user.createIndex({ username: 1 }, { unique: true });

// ---------------------------------------------------------------------------
// 3. payload_corpus - the labelled dataset
// ---------------------------------------------------------------------------
db.createCollection("payload_corpus", {
  validator: {
    $jsonSchema: {
      bsonType: "object",
      required: ["payload", "label", "attack_class"],
      properties: {
        payload:      { bsonType: "string", maxLength: 1000 },
        label:        { enum: [0, 1] },
        attack_class: { bsonType: "string", maxLength: 32 }
      }
    }
  }
});
db.payload_corpus.createIndex({ attack_class: 1, label: 1 });

// ---------------------------------------------------------------------------
// 4. audit_log - append-only evidence, capped by a TTL index so that the
//    evidence store cannot grow without bound (retention: 90 days)
// ---------------------------------------------------------------------------
db.createCollection("audit_log");
db.audit_log.createIndex({ event_ts: 1 }, { expireAfterSeconds: 60 * 60 * 24 * 90 });
db.audit_log.createIndex({ verdict: 1, event_ts: -1 });
db.audit_log.createIndex({ src_module: 1 });

// ---------------------------------------------------------------------------
// 5. eval_result - metrics produced by the in-database pipeline
// ---------------------------------------------------------------------------
db.createCollection("eval_result");

// ---------------------------------------------------------------------------
// 6. Seed users
// ---------------------------------------------------------------------------
db.app_user.insertMany([
  { username: "admin", password_hash: "9c1185a5c5e9fc54612808977ee8f548b2258d31",
    role_code: "ADMIN", email: "admin@pemsb.test", created_at: new Date() },
  { username: "eddie", password_hash: "b6589fc6ab0dc82cf12099d1c2d40ab994e8410c",
    role_code: "STAFF", email: "eddie@pemsb.test", created_at: new Date() },
  { username: "siti",  password_hash: "356a192b7913b04c54574d18c28d46e6395428ab",
    role_code: "USER",  email: "siti@pemsb.test",  created_at: new Date() }
]);

// ---------------------------------------------------------------------------
// 7. Role-based access control: the same least-privilege split as Oracle.
//    sgAppRole   - read/write application data, read the corpus, no sight of
//                  the audit trail, no dropCollection privilege
//    sgAuditRole - read the audit trail only
// ---------------------------------------------------------------------------
try { db.dropRole("sgAppRole"); }   catch (e) {}
try { db.dropRole("sgAuditRole"); } catch (e) {}

db.createRole({
  role: "sgAppRole",
  privileges: [
    { resource: { db: "sqliguard", collection: "app_user" },
      actions: ["find", "insert", "update"] },
    { resource: { db: "sqliguard", collection: "payload_corpus" },
      actions: ["find"] },
    { resource: { db: "sqliguard", collection: "audit_log" },
      actions: ["insert"] }          // write-only: can report, cannot read
  ],
  roles: []
});

db.createRole({
  role: "sgAuditRole",
  privileges: [
    { resource: { db: "sqliguard", collection: "audit_log" },
      actions: ["find"] },
    { resource: { db: "sqliguard", collection: "eval_result" },
      actions: ["find"] }
  ],
  roles: []
});

// Create the accounts only on a server started with --auth.
// db.createUser({ user: "sg_webapp",  pwd: "WebApp#2026", roles: ["sgAppRole"] });
// db.createUser({ user: "sg_auditor", pwd: "Audit#2026",  roles: ["sgAuditRole"] });

print("collections : " + db.getCollectionNames().join(", "));
print("app_user    : " + db.app_user.countDocuments({}) + " documents");
print("roles       : " + db.getRoles({ showBuiltinRoles: false })
                            .map(r => r.role).join(", "));
