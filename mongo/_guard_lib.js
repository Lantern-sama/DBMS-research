// ===========================================================================
//  _guard_lib.js
//  Shared helper loaded by the other MongoDB scripts:
//      load("mongo/_guard_lib.js")
//  Provides GUARD_THRESHOLD, normExpr() and guardStages().
// ===========================================================================

GUARD_THRESHOLD = 2.5;          // tuned on the training split

// Normalisation expressed with aggregation operators only: percent-decoding,
// inline-comment collapsing, '+' decoding and case folding.
normExpr = function (fieldRef) {
  const pairs = [["%20", " "], ["%09", " "], ["%27", "'"], ["%22", "\""],
                 ["%3D", "="], ["%3d", "="], ["%3B", ";"], ["%3b", ";"],
                 ["%2D", "-"], ["%2d", "-"], ["%28", "("], ["%29", ")"],
                 ["%2A", "*"], ["%2a", "*"], ["%2F", "/"], ["%2f", "/"],
                 ["%7C", "|"], ["%7c", "|"], ["%23", "#"], ["+", " "],
                 ["/**/", " "]];
  let expr = fieldRef;
  for (const [f, t] of pairs) {
    expr = { $replaceAll: { input: expr, find: f, replacement: t } };
  }
  return { $toLower: expr };
};

// Detection stages: adds norm, risk_score, fired_rules and verdict.
guardStages = function (textField) {
  return [
    { $lookup: { from: "guard_rules",
                 pipeline: [{ $match: { enabled: true } }],
                 as: "_rules" } },
    { $set: { norm: normExpr("$" + textField) } },
    { $set: { _hits: { $filter: {
        input: "$_rules", as: "r",
        cond: { $regexMatch: { input: "$norm", regex: "$$r.pattern",
                               options: "i" } } } } } },
    { $set: { risk_score: { $sum: "$_hits.weight" },
              fired_rules: "$_hits.rid" } },
    { $set: { verdict: { $cond: [{ $gte: ["$risk_score", GUARD_THRESHOLD] },
                                 1, 0] } } },
    { $unset: ["_rules", "_hits"] }
  ];
};
