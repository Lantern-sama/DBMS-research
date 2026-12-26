-- ============================================================================
--  06_benchmark.sql
--  Database-level cost of the guard. Four scenarios are timed with
--  DBMS_UTILITY.GET_TIME (centiseconds) over N iterations, and the per-call
--  cost in microseconds is stored in SG_LATENCY_RESULT.
--
--      S1_query_only          parameterised lookup, no detection
--      S2_guard_only          detection only, no database access
--      S3_guard_plus_query    detection followed by the lookup
--      S4_guard_query_audit   detection, lookup and audit-log write
--
--  Connect as SQLIGUARD. Adjust c_iter for a longer or shorter run.
-- ============================================================================
SET SERVEROUTPUT ON
SET TIMING ON

DECLARE
  c_iter   CONSTANT PLS_INTEGER := 2000;
  v_t0     PLS_INTEGER;
  v_cs     PLS_INTEGER;
  v_cnt    NUMBER;
  v_dummy  NUMBER;
  v_benign CONSTANT VARCHAR2(64) := 'eddie';
  v_attack CONSTANT VARCHAR2(64) := ''' OR 1=1 --';
  v_pass   CONSTANT VARCHAR2(64) := 'b6589fc6ab0dc82cf12099d1c2d40ab994e8410c';

  PROCEDURE record_run (p_scenario IN VARCHAR2, p_cs IN PLS_INTEGER) IS
    v_us NUMBER := (p_cs * 10000) / c_iter;   -- centiseconds -> us per call
  BEGIN
    INSERT INTO sg_latency_result (scenario, iterations, total_cs, per_call_us)
    VALUES (p_scenario, c_iter, p_cs, ROUND(v_us, 3));
    DBMS_OUTPUT.PUT_LINE(RPAD(p_scenario, 24) || ' total='
      || LPAD(p_cs, 6) || ' cs   per call=' || TO_CHAR(ROUND(v_us, 1)) || ' us');
  END record_run;
BEGIN
  DBMS_OUTPUT.PUT_LINE('iterations per scenario = ' || c_iter);
  DBMS_OUTPUT.PUT_LINE(RPAD('-', 72, '-'));

  -- warm-up so that parsing and caching are not measured
  FOR i IN 1 .. 200 LOOP
    v_dummy := authenticate_parameterised(v_benign, v_pass);
    v_dummy := sqli_guard.is_malicious(v_benign);
  END LOOP;

  -- S1 ----------------------------------------------------------------------
  v_t0 := DBMS_UTILITY.GET_TIME;
  FOR i IN 1 .. c_iter LOOP
    SELECT COUNT(*) INTO v_cnt FROM sg_app_user
    WHERE username = v_benign AND password_hash = v_pass;
  END LOOP;
  v_cs := DBMS_UTILITY.GET_TIME - v_t0;
  record_run('S1_query_only', v_cs);

  -- S2 ----------------------------------------------------------------------
  v_t0 := DBMS_UTILITY.GET_TIME;
  FOR i IN 1 .. c_iter LOOP
    v_dummy := sqli_guard.is_malicious(v_benign);
  END LOOP;
  v_cs := DBMS_UTILITY.GET_TIME - v_t0;
  record_run('S2_guard_only_benign', v_cs);

  v_t0 := DBMS_UTILITY.GET_TIME;
  FOR i IN 1 .. c_iter LOOP
    v_dummy := sqli_guard.is_malicious(v_attack);
  END LOOP;
  v_cs := DBMS_UTILITY.GET_TIME - v_t0;
  record_run('S2_guard_only_attack', v_cs);

  -- S3 ----------------------------------------------------------------------
  v_t0 := DBMS_UTILITY.GET_TIME;
  FOR i IN 1 .. c_iter LOOP
    IF sqli_guard.is_malicious(v_benign) = 0 THEN
      SELECT COUNT(*) INTO v_cnt FROM sg_app_user
      WHERE username = v_benign AND password_hash = v_pass;
    END IF;
  END LOOP;
  v_cs := DBMS_UTILITY.GET_TIME - v_t0;
  record_run('S3_guard_plus_query', v_cs);

  -- S4 ----------------------------------------------------------------------
  v_t0 := DBMS_UTILITY.GET_TIME;
  FOR i IN 1 .. c_iter LOOP
    v_dummy := sqli_guard.inspect('BENCH', v_attack);
  END LOOP;
  v_cs := DBMS_UTILITY.GET_TIME - v_t0;
  record_run('S4_guard_query_audit', v_cs);

  COMMIT;
  DBMS_OUTPUT.PUT_LINE(RPAD('-', 72, '-'));
END;
/

-- ---------------------------------------------------------------------------
-- Derived overhead figures used in the report
-- ---------------------------------------------------------------------------
SELECT scenario, iterations, total_cs, per_call_us,
       ROUND(per_call_us
             - MAX(CASE WHEN scenario = 'S1_query_only' THEN per_call_us END)
               OVER (), 3) AS overhead_us_vs_s1
FROM   sg_latency_result
ORDER  BY run_id;

-- audit-log storage growth
SELECT segment_name, bytes, ROUND(bytes / 1024 / 1024, 3) AS mb
FROM   user_segments
WHERE  segment_name IN ('SG_AUDIT_LOG', 'SG_PAYLOAD_CORPUS', 'SG_APP_USER')
ORDER  BY segment_name;

SELECT COUNT(*) AS audit_rows,
       ROUND(AVG(LENGTH(raw_input) + NVL(LENGTH(norm_input), 0)
                 + NVL(LENGTH(features), 0)), 1) AS avg_payload_bytes
FROM   sg_audit_log;
SET TIMING OFF
