-- ============================================================================
--  05_integrity.sql
--  Data-integrity layer: declarative constraints plus a detection trigger that
--  refuses to persist tainted values. Connect as SQLIGUARD.
-- ============================================================================
SET SERVEROUTPUT ON

-- ---------------------------------------------------------------------------
-- 1. Detection trigger on the application table
--    Declarative constraints cannot express "this value is an attack payload",
--    so the detector is attached to the DML path itself. The attempt is
--    recorded before the statement is rejected.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE TRIGGER trg_sg_app_user_guard
  BEFORE INSERT OR UPDATE ON sg_app_user
  FOR EACH ROW
DECLARE
  v_score NUMBER;
BEGIN
  FOR r IN (SELECT :NEW.username AS v FROM dual
            UNION ALL SELECT :NEW.email FROM dual) LOOP
    IF r.v IS NOT NULL THEN
      v_score := sqli_guard.score_payload(r.v);
      IF v_score >= sqli_guard.c_threshold THEN
        sqli_guard.log_event('TRG_APP_USER', r.v, v_score,
                             sqli_guard.explain_payload(r.v), 1);
        RAISE_APPLICATION_ERROR(-20001,
          'SQLI-Guard: tainted value rejected (risk score ' || v_score || ')');
      END IF;
    END IF;
  END LOOP;
END;
/

SHOW ERRORS TRIGGER trg_sg_app_user_guard

-- ---------------------------------------------------------------------------
-- 2. Integrity test matrix
-- ---------------------------------------------------------------------------
DECLARE
  PROCEDURE try_insert (p_label IN VARCHAR2, p_user IN VARCHAR2,
                        p_email IN VARCHAR2 DEFAULT NULL) IS
  BEGIN
    INSERT INTO sg_app_user (username, password_hash, email)
    VALUES (p_user, 'da39a3ee5e6b4b0d3255bfef95601890afd80709', p_email);
    DBMS_OUTPUT.PUT_LINE(RPAD(p_label, 34) || ' -> accepted');
    ROLLBACK;
  EXCEPTION
    WHEN OTHERS THEN
      DBMS_OUTPUT.PUT_LINE(RPAD(p_label, 34) || ' -> rejected: '
        || SUBSTR(SQLERRM, 1, 70));
      ROLLBACK;
  END;
BEGIN
  try_insert('valid row',                 'nurul_a',   'nurul@pemsb.test');
  try_insert('duplicate username (UQ)',   'admin',     'x@pemsb.test');
  try_insert('username too short (CK)',   'ab',        'y@pemsb.test');
  try_insert('tautology payload (TRG)',   ''' OR 1=1 --');
  try_insert('stacked DDL payload (TRG)', '''; DROP TABLE sg_app_user; --');
  try_insert('payload in email (TRG)',    'zahra_k',
             'a@b.com'' UNION SELECT NULL FROM all_users --');
END;
/

-- ---------------------------------------------------------------------------
-- 3. Declarative constraint inventory used in the report
-- ---------------------------------------------------------------------------
SELECT table_name, constraint_name,
       DECODE(constraint_type, 'P','PRIMARY KEY', 'U','UNIQUE',
              'C','CHECK/NOT NULL', 'R','FOREIGN KEY', constraint_type) AS kind,
       status
FROM   user_constraints
WHERE  table_name LIKE 'SG\_%' ESCAPE '\'
ORDER  BY table_name, constraint_type, constraint_name;

-- attempts that the trigger rejected
SELECT src_module, COUNT(*) AS rejected_writes
FROM   sg_audit_log
WHERE  src_module = 'TRG_APP_USER'
GROUP  BY src_module;
