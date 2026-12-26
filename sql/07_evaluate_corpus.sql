-- ============================================================================
--  07_evaluate_corpus.sql
--  In-database evaluation of the PL/SQL detector over the loaded corpus.
--  Load the corpus first with:  python src/load_corpus_oracle.py
--  Connect as SQLIGUARD.
-- ============================================================================
SET SERVEROUTPUT ON
SET LINESIZE 160
SET PAGESIZE 100

-- ---------------------------------------------------------------------------
-- 1. Confusion matrix and the derived effectiveness metrics
-- ---------------------------------------------------------------------------
INSERT INTO sg_eval_result (detector, tp, fp, tn, fn, accuracy,
                            precision_pct, recall_pct, f1_pct, fpr_pct)
WITH scored AS (
  SELECT label, sqli_guard.is_malicious(payload_text) AS pred
  FROM   sg_payload_corpus
), cm AS (
  SELECT SUM(CASE WHEN label = 1 AND pred = 1 THEN 1 ELSE 0 END) AS tp,
         SUM(CASE WHEN label = 0 AND pred = 1 THEN 1 ELSE 0 END) AS fp,
         SUM(CASE WHEN label = 0 AND pred = 0 THEN 1 ELSE 0 END) AS tn,
         SUM(CASE WHEN label = 1 AND pred = 0 THEN 1 ELSE 0 END) AS fn
  FROM   scored
)
SELECT 'SQLI-Guard PL/SQL', tp, fp, tn, fn,
       ROUND(100 * (tp + tn) / (tp + tn + fp + fn), 3),
       ROUND(100 * tp / NULLIF(tp + fp, 0), 3),
       ROUND(100 * tp / NULLIF(tp + fn, 0), 3),
       ROUND(100 * 2 * tp / NULLIF(2 * tp + fp + fn, 0), 3),
       ROUND(100 * fp / NULLIF(fp + tn, 0), 3)
FROM   cm;
COMMIT;

SELECT detector, tp, fp, tn, fn, accuracy, precision_pct, recall_pct,
       f1_pct, fpr_pct
FROM   sg_eval_result
ORDER  BY run_id;

-- ---------------------------------------------------------------------------
-- 2. Recall per attack class (and false-positive rate per benign input kind)
-- ---------------------------------------------------------------------------
SELECT attack_class,
       label,
       COUNT(*) AS samples,
       SUM(sqli_guard.is_malicious(payload_text)) AS flagged,
       ROUND(100 * SUM(sqli_guard.is_malicious(payload_text)) / COUNT(*), 2)
         AS flagged_pct
FROM   sg_payload_corpus
GROUP  BY attack_class, label
ORDER  BY label DESC, attack_class;

-- ---------------------------------------------------------------------------
-- 3. Score distribution: separation between the two classes
-- ---------------------------------------------------------------------------
SELECT label,
       MIN(s) AS min_score, ROUND(AVG(s), 2) AS avg_score, MAX(s) AS max_score,
       ROUND(MEDIAN(s), 2) AS median_score
FROM   (SELECT label, sqli_guard.score_payload(payload_text) AS s
        FROM   sg_payload_corpus)
GROUP  BY label
ORDER  BY label;

-- ---------------------------------------------------------------------------
-- 4. The misclassified rows, for the discussion section
-- ---------------------------------------------------------------------------
SELECT 'FALSE POSITIVE' AS kind, attack_class,
       SUBSTR(payload_text, 1, 72) AS payload,
       sqli_guard.score_payload(payload_text) AS score,
       SUBSTR(sqli_guard.explain_payload(payload_text), 1, 40) AS features
FROM   sg_payload_corpus
WHERE  label = 0 AND sqli_guard.is_malicious(payload_text) = 1
UNION ALL
SELECT 'FALSE NEGATIVE', attack_class,
       SUBSTR(payload_text, 1, 72),
       sqli_guard.score_payload(payload_text),
       SUBSTR(NVL(sqli_guard.explain_payload(payload_text), '-'), 1, 40)
FROM   sg_payload_corpus
WHERE  label = 1 AND sqli_guard.is_malicious(payload_text) = 0
ORDER  BY 1, 4 DESC;

-- ---------------------------------------------------------------------------
-- 5. Stage-1 short-circuit rate
-- ---------------------------------------------------------------------------
SELECT label,
       COUNT(*) AS samples,
       SUM(1 - sqli_guard.stage1_suspicious(payload_text)) AS released_at_stage1,
       ROUND(100 * SUM(1 - sqli_guard.stage1_suspicious(payload_text))
             / COUNT(*), 2) AS released_pct
FROM   sg_payload_corpus
GROUP  BY label
ORDER  BY label;
