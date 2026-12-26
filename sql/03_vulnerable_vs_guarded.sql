-- ============================================================================
--  03_vulnerable_vs_guarded.sql
--  Demonstrates the attack surface and the three defence layers:
--     (a) concatenated dynamic SQL              -> vulnerable
--     (b) bind variables only                   -> injection neutralised,
--                                                  but no evidence recorded
--     (c) bind variables + SQLI_GUARD.inspect   -> neutralised and recorded
--  Connect as SQLIGUARD.
-- ============================================================================
SET SERVEROUTPUT ON

-- ---------------------------------------------------------------------------
-- (a) VULNERABLE: the payload becomes part of the statement text
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION authenticate_vulnerable (p_user IN VARCHAR2,
                                                    p_pass IN VARCHAR2)
  RETURN NUMBER AS
  v_sql   VARCHAR2(4000);
  v_count NUMBER;
BEGIN
  v_sql := 'SELECT COUNT(*) FROM sg_app_user WHERE username = ''' || p_user ||
           ''' AND password_hash = ''' || p_pass || '''';
  DBMS_OUTPUT.PUT_LINE('  [vulnerable] ' || v_sql);
  EXECUTE IMMEDIATE v_sql INTO v_count;
  RETURN v_count;
EXCEPTION
  WHEN OTHERS THEN
    DBMS_OUTPUT.PUT_LINE('  [vulnerable] statement failed: ' || SQLERRM);
    RETURN -1;
END authenticate_vulnerable;
/

-- ---------------------------------------------------------------------------
-- (b) PARAMETERISED: the payload can only ever be a value
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION authenticate_parameterised (p_user IN VARCHAR2,
                                                       p_pass IN VARCHAR2)
  RETURN NUMBER AS
  v_count NUMBER;
BEGIN
  SELECT COUNT(*) INTO v_count
  FROM   sg_app_user
  WHERE  username = p_user
  AND    password_hash = p_pass;
  RETURN v_count;
END authenticate_parameterised;
/

-- ---------------------------------------------------------------------------
-- (c) GUARDED: detection first, then the parameterised statement
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION authenticate_guarded (p_user IN VARCHAR2,
                                                 p_pass IN VARCHAR2)
  RETURN NUMBER AS
  v_count NUMBER;
BEGIN
  IF sqli_guard.inspect('AUTH', p_user) = 1
     OR sqli_guard.inspect('AUTH', p_pass) = 1 THEN
    RETURN -2;                       -- rejected and written to sg_audit_log
  END IF;
  SELECT COUNT(*) INTO v_count
  FROM   sg_app_user
  WHERE  username = p_user
  AND    password_hash = p_pass;
  RETURN v_count;
END authenticate_guarded;
/

-- ---------------------------------------------------------------------------
-- Demonstration: one benign login and four classic payloads
-- ---------------------------------------------------------------------------
DECLARE
  TYPE t_arr IS TABLE OF VARCHAR2(200);
  v_users t_arr := t_arr(
    'eddie',
    ''' OR 1=1 --',
    'admin''--',
    ''' UNION ALL SELECT NULL, NULL, NULL, NULL, NULL, NULL FROM all_tables --',
    '''; DROP TABLE sg_app_user; --');
  v_total NUMBER;
BEGIN
  SELECT COUNT(*) INTO v_total FROM sg_app_user;
  DBMS_OUTPUT.PUT_LINE('rows in sg_app_user = ' || v_total);
  DBMS_OUTPUT.PUT_LINE(RPAD('-', 78, '-'));
  FOR i IN 1 .. v_users.COUNT LOOP
    DBMS_OUTPUT.PUT_LINE('input: ' || v_users(i));
    DBMS_OUTPUT.PUT_LINE('  vulnerable     rows returned = '
      || authenticate_vulnerable(v_users(i), 'x'));
    DBMS_OUTPUT.PUT_LINE('  parameterised  rows returned = '
      || authenticate_parameterised(v_users(i), 'x'));
    DBMS_OUTPUT.PUT_LINE('  guarded        rows returned = '
      || authenticate_guarded(v_users(i), 'x')
      || '   (-2 = blocked by SQLI_GUARD)');
    DBMS_OUTPUT.PUT_LINE(RPAD('-', 78, '-'));
  END LOOP;
END;
/

-- evidence written by layer (c)
SELECT event_id, src_module, risk_score, verdict,
       SUBSTR(raw_input, 1, 40) AS raw_input,
       SUBSTR(features, 1, 48)  AS features
FROM   sg_audit_log
ORDER  BY event_id;
