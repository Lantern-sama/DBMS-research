-- ============================================================================
--  02_sqli_guard_pkg.sql
--  SQLI-Guard : in-database detection engine (PL/SQL)
--  Connect as SQLIGUARD before running.
--
--  The package implements the same two-stage detector as the Python reference
--  implementation (src/detectors.py): a cheap lexical gate (STAGE 1) followed
--  by weighted feature scoring over a normalised payload (STAGE 2).
--  Decision threshold c_threshold is the value tuned on the training split.
-- ============================================================================

CREATE OR REPLACE PACKAGE sqli_guard AS

  c_threshold   CONSTANT NUMBER := 2.5;   -- tuned on the training split
  c_version     CONSTANT VARCHAR2(10) := '1.0';

  -- Canonicalise an input: percent-decode, strip comments, fold CHR(),
  -- collapse whitespace, lower-case.
  FUNCTION normalise (p_in IN VARCHAR2) RETURN VARCHAR2;

  -- STAGE 1 gate: 1 when the input must be scored, 0 when it cannot possibly
  -- express an injection and is released immediately.
  FUNCTION stage1_suspicious (p_in IN VARCHAR2) RETURN NUMBER;

  -- STAGE 2: total risk score of the input.
  FUNCTION score_payload (p_in IN VARCHAR2) RETURN NUMBER;

  -- Comma-separated list of the features that fired (for the audit trail).
  FUNCTION explain_payload (p_in IN VARCHAR2) RETURN VARCHAR2;

  -- Final verdict: 1 = malicious, 0 = benign.
  FUNCTION is_malicious (p_in IN VARCHAR2) RETURN NUMBER;

  -- Append-only audit write. Uses an autonomous transaction so that the
  -- evidence survives a rollback of the offending application transaction.
  PROCEDURE log_event (p_module   IN VARCHAR2,
                       p_raw      IN VARCHAR2,
                       p_score    IN NUMBER   DEFAULT NULL,
                       p_features IN VARCHAR2 DEFAULT NULL,
                       p_verdict  IN NUMBER   DEFAULT NULL);

  -- Convenience wrapper: score, log, and return the verdict in one call.
  FUNCTION inspect (p_module IN VARCHAR2, p_in IN VARCHAR2) RETURN NUMBER;

END sqli_guard;
/

CREATE OR REPLACE PACKAGE BODY sqli_guard AS

  -- ------------------------------------------------------------------ --
  -- keyword vocabulary (kept identical to the Python implementation)
  -- ------------------------------------------------------------------ --
  TYPE t_kw IS TABLE OF VARCHAR2(16);

  g_kw  t_kw := t_kw('select','union','insert','update','delete','drop',
                     'truncate','alter','grant','revoke','exec','execute',
                     'declare','cast','convert','having','where','from',
                     'order','group','sleep','waitfor','benchmark','substr',
                     'substring','ascii','char','concat','null','like',
                     'between','shutdown','or','and');

  -- dense keywords = vocabulary minus the four that occur in ordinary English
  FUNCTION is_dense_kw (p_tok IN VARCHAR2) RETURN BOOLEAN IS
  BEGIN
    IF p_tok IN ('or','and','null','char') THEN
      RETURN FALSE;
    END IF;
    FOR i IN 1 .. g_kw.COUNT LOOP
      IF g_kw(i) = p_tok THEN RETURN TRUE; END IF;
    END LOOP;
    RETURN FALSE;
  END is_dense_kw;

  FUNCTION is_kw (p_tok IN VARCHAR2) RETURN BOOLEAN IS
  BEGIN
    FOR i IN 1 .. g_kw.COUNT LOOP
      IF g_kw(i) = p_tok THEN RETURN TRUE; END IF;
    END LOOP;
    RETURN FALSE;
  END is_kw;

  -- ------------------------------------------------------------------ --
  -- normalisation
  -- ------------------------------------------------------------------ --
  FUNCTION pct_decode (p_in IN VARCHAR2) RETURN VARCHAR2 IS
    v VARCHAR2(4000) := p_in;
  BEGIN
    v := REPLACE(v, '%20', ' ');
    v := REPLACE(v, '%09', ' ');
    v := REPLACE(v, '%27', '''');
    v := REPLACE(v, '%22', '"');
    v := REPLACE(v, '%3D', '=');  v := REPLACE(v, '%3d', '=');
    v := REPLACE(v, '%3B', ';');  v := REPLACE(v, '%3b', ';');
    v := REPLACE(v, '%2D', '-');  v := REPLACE(v, '%2d', '-');
    v := REPLACE(v, '%28', '(');
    v := REPLACE(v, '%29', ')');
    v := REPLACE(v, '%2A', '*');  v := REPLACE(v, '%2a', '*');
    v := REPLACE(v, '%2F', '/');  v := REPLACE(v, '%2f', '/');
    v := REPLACE(v, '%7C', '|');  v := REPLACE(v, '%7c', '|');
    v := REPLACE(v, '%23', '#');
    v := REPLACE(v, '%25', '%');
    RETURN v;
  END pct_decode;

  FUNCTION fold_chr (p_in IN VARCHAR2) RETURN VARCHAR2 IS
    v      VARCHAR2(4000) := p_in;
    v_hit  VARCHAR2(32);
    v_num  VARCHAR2(8);
    v_loop PLS_INTEGER := 0;
  BEGIN
    LOOP
      v_loop := v_loop + 1;
      EXIT WHEN v_loop > 12;
      v_hit := REGEXP_SUBSTR(v, 'chr[[:space:]]*\([[:space:]]*[0-9]{1,3}[[:space:]]*\)');
      EXIT WHEN v_hit IS NULL;
      v_num := REGEXP_SUBSTR(v_hit, '[0-9]{1,3}');
      v := REPLACE(v, v_hit, CHR(TO_NUMBER(v_num)));
    END LOOP;
    RETURN v;
  END fold_chr;

  FUNCTION normalise (p_in IN VARCHAR2) RETURN VARCHAR2 IS
    v VARCHAR2(4000) := NVL(p_in, '');
  BEGIN
    v := pct_decode(v);
    v := pct_decode(v);                                   -- double encoding
    v := REPLACE(v, '+', ' ');
    v := LOWER(v);
    v := REGEXP_REPLACE(v, '/\*.*?\*/', ' ', 1, 0, 'n');  -- inline comments
    v := fold_chr(v);
    v := REGEXP_REPLACE(v, '[[:space:]]+', ' ');
    RETURN TRIM(v);
  END normalise;

  -- ------------------------------------------------------------------ --
  -- STAGE 1
  -- ------------------------------------------------------------------ --
  FUNCTION stage1_suspicious (p_in IN VARCHAR2) RETURN NUMBER IS
    v_low VARCHAR2(4000) := LOWER(NVL(p_in, ''));
    v_tok VARCHAR2(64);
    i     PLS_INTEGER := 1;
  BEGIN
    -- any character that could terminate a literal, chain a statement,
    -- open a function call or carry an encoding
    IF REGEXP_LIKE(p_in, '[''";=()%{}$\\*|<>#-]') THEN
      RETURN 1;
    END IF;
    LOOP
      v_tok := REGEXP_SUBSTR(v_low, '[a-z_]+', 1, i);
      EXIT WHEN v_tok IS NULL;
      IF is_kw(v_tok) THEN RETURN 1; END IF;
      i := i + 1;
    END LOOP;
    RETURN 0;
  END stage1_suspicious;

  -- ------------------------------------------------------------------ --
  -- individual features
  -- ------------------------------------------------------------------ --
  FUNCTION f01_tautology (p_norm IN VARCHAR2) RETURN BOOLEAN IS
    c_pat CONSTANT VARCHAR2(400) :=
      q'[(or|and|xor|\|\|)[^a-z0-9]{0,4}('|")?([a-z0-9]{1,12})('|")?[[:space:]]*(=|<>|!=|>=|<=|>|<|like)[[:space:]]*('|")?([a-z0-9]{1,12})]';
    v_hit VARCHAR2(200);
    v_l   VARCHAR2(32);
    v_r   VARCHAR2(32);
    v_op  VARCHAR2(8);
  BEGIN
    -- tautology of the form  <bool-op> <literal> <cmp> <literal>
    v_hit := REGEXP_SUBSTR(p_norm, c_pat);
    IF v_hit IS NOT NULL THEN
      v_l  := REGEXP_SUBSTR(p_norm, c_pat, 1, 1, NULL, 3);
      v_op := REGEXP_SUBSTR(p_norm, c_pat, 1, 1, NULL, 5);
      v_r  := REGEXP_SUBSTR(p_norm, c_pat, 1, 1, NULL, 7);
      IF v_l = v_r THEN
        RETURN TRUE;
      END IF;
      IF REGEXP_LIKE(v_l, '^[0-9]+$') AND REGEXP_LIKE(v_r, '^[0-9]+$') THEN
        IF v_op IN ('=', '<>', '!=') THEN
          RETURN TRUE;
        ELSIF v_op IN ('>', '>=') AND TO_NUMBER(v_l) >= TO_NUMBER(v_r) THEN
          RETURN TRUE;
        ELSIF v_op IN ('<', '<=') AND TO_NUMBER(v_l) <= TO_NUMBER(v_r) THEN
          RETURN TRUE;
        END IF;
      END IF;
    END IF;
    -- BETWEEN form:  or 1 between 1 and 2
    IF REGEXP_LIKE(p_norm,
         q'[(or|and|\|\|)[[:space:]]*[0-9]{1,6}[[:space:]]+between[[:space:]]+[0-9]{1,6}[[:space:]]+and[[:space:]]+[0-9]{1,6}]')
    THEN
      RETURN TRUE;
    END IF;
    RETURN FALSE;
  EXCEPTION
    WHEN OTHERS THEN RETURN FALSE;
  END f01_tautology;

  FUNCTION f04_comment_terminator (p_norm IN VARCHAR2) RETURN BOOLEAN IS
  BEGIN
    IF NOT REGEXP_LIKE(p_norm, '(--|#)[[:space:]]*[-a-z0-9_]*[[:space:]]*$') THEN
      RETURN FALSE;
    END IF;
    RETURN REGEXP_LIKE(p_norm,
             q'[['";=()]|(^|[^a-z0-9_])(or|and|union|select)([^a-z0-9_]|$)]');
  END f04_comment_terminator;

  FUNCTION f12_encoding_evasion (p_raw IN VARCHAR2) RETURN BOOLEAN IS
    v_tok VARCHAR2(64);
    i     PLS_INTEGER := 1;
  BEGIN
    IF REGEXP_LIKE(p_raw,
         '%(27|22|3d|3b|20|09|2d)|(^|[^a-z0-9_])0x[0-9a-f]{2,}|chr[[:space:]]*\(',
         'i')
    THEN
      RETURN TRUE;
    END IF;
    -- mixed-case SQL keyword, e.g. UNiOn / SeLeCt
    LOOP
      v_tok := REGEXP_SUBSTR(p_raw, '[A-Za-z]{2,10}', 1, i);
      EXIT WHEN v_tok IS NULL;
      IF is_kw(LOWER(v_tok))
         AND v_tok <> LOWER(v_tok)
         AND v_tok <> UPPER(v_tok)
         AND v_tok <> INITCAP(v_tok)
      THEN
        RETURN TRUE;
      END IF;
      i := i + 1;
    END LOOP;
    RETURN FALSE;
  END f12_encoding_evasion;

  FUNCTION f17_keyword_density (p_norm IN VARCHAR2) RETURN BOOLEAN IS
    v_tok  VARCHAR2(64);
    i      PLS_INTEGER := 1;
    v_seen VARCHAR2(1000) := '|';
    v_cnt  PLS_INTEGER := 0;
  BEGIN
    LOOP
      v_tok := REGEXP_SUBSTR(p_norm, '[a-z_$]+', 1, i);
      EXIT WHEN v_tok IS NULL;
      IF is_dense_kw(v_tok) AND INSTR(v_seen, '|' || v_tok || '|') = 0 THEN
        v_seen := v_seen || v_tok || '|';
        v_cnt  := v_cnt + 1;
      END IF;
      i := i + 1;
    END LOOP;
    RETURN v_cnt >= 3;
  END f17_keyword_density;

  -- ------------------------------------------------------------------ --
  -- scoring
  -- ------------------------------------------------------------------ --
  PROCEDURE evaluate (p_in    IN  VARCHAR2,
                      p_score OUT NUMBER,
                      p_feat  OUT VARCHAR2) IS
    v_norm VARCHAR2(4000);
    v_s    NUMBER := 0;
    v_f    VARCHAR2(500) := NULL;

    PROCEDURE add (p_name IN VARCHAR2, p_w IN NUMBER, p_hit IN BOOLEAN) IS
    BEGIN
      IF p_hit THEN
        v_s := v_s + p_w;
        v_f := CASE WHEN v_f IS NULL THEN p_name ELSE v_f || ',' || p_name END;
      END IF;
    END add;
  BEGIN
    IF stage1_suspicious(p_in) = 0 THEN
      p_score := 0; p_feat := NULL; RETURN;
    END IF;

    v_norm := normalise(p_in);

    add('f01_tautology', 3.0, f01_tautology(v_norm));

    add('f02_union_select', 3.0, REGEXP_LIKE(v_norm,
      '(^|[^a-z0-9_])union[[:space:]]*(all[[:space:]]*)?select([^a-z0-9_]|$)'));

    add('f03_stacked_query', 3.0, REGEXP_LIKE(v_norm,
      ';[[:space:]]*(drop|delete|update|insert|grant|revoke|shutdown|truncate|alter|exec)([^a-z0-9_]|$)'));

    add('f04_comment_terminator', 1.5, f04_comment_terminator(v_norm));

    add('f05_time_delay', 3.0, REGEXP_LIKE(v_norm,
      '(dbms_lock\.sleep|dbms_session\.sleep|(^|[^a-z0-9_])sleep|pg_sleep|benchmark)[[:space:]]*\(|waitfor[[:space:]]+delay'));

    add('f06_blind_probe', 2.5, REGEXP_LIKE(v_norm,
      '(ascii|ord)[[:space:]]*\([[:space:]]*(substr|substring)|(substr|substring|length)[[:space:]]*\([[:space:]]*\(?[[:space:]]*select([^a-z0-9_]|$)'));

    add('f07_subselect', 2.0, REGEXP_LIKE(v_norm,
      '(^|[^a-z0-9_])select.{0,60}(^|[^a-z0-9_])from([^a-z0-9_]|$)'));

    add('f08_metadata_object', 2.0, REGEXP_LIKE(v_norm,
      '(all_tables|user_tables|all_tab_columns|all_users|information_schema|v\$version|pg_catalog|sqlite_master|msysobjects)|from[[:space:]]+dual([^a-z0-9_]|$)'));

    add('f09_error_channel', 3.0, REGEXP_LIKE(v_norm,
      '(utl_inaddr|ctxsys\.|extractvalue|updatexml|xmltype|@@version)|convert[[:space:]]*\([[:space:]]*int'));

    add('f10_ddl_dml', 3.0, REGEXP_LIKE(v_norm,
      'drop[[:space:]]+(table|database)([^a-z0-9_]|$)|delete[[:space:]]+from([^a-z0-9_]|$)|update[[:space:]]+[a-z0-9_]+[[:space:]]+set([^a-z0-9_]|$)|insert[[:space:]]+into([^a-z0-9_]|$)|grant[[:space:]]+[a-z0-9_]+[[:space:]]+to([^a-z0-9_]|$)|truncate[[:space:]]+table([^a-z0-9_]|$)|(^|[^a-z0-9_])shutdown([^a-z0-9_]|$)'));

    add('f11_quote_break', 2.0, REGEXP_LIKE(v_norm,
      q'[('|")[[:space:]]*(or([^a-z0-9_]|$)|and([^a-z0-9_]|$)|union([^a-z0-9_]|$)|;|--|\)|\|\|)]'));

    add('f12_encoding_evasion', 1.5, f12_encoding_evasion(p_in));

    add('f13_nosql_operator', 3.0, REGEXP_LIKE(v_norm,
      '\$(ne|gte|gt|lte|lt|regex|where|expr|function|in|nin|or|and|comment)([^a-z0-9_]|$)'));

    add('f14_credential_bypass', 2.0, REGEXP_LIKE(v_norm,
      q'[(^|[^a-z0-9_])(admin|administrator|root|sa)[[:space:]]*('|")]'));

    add('f15_order_by_probe', 2.0, REGEXP_LIKE(v_norm,
      q'[(^|[^a-z0-9_])order[[:space:]]+by[[:space:]]+([0-9]+|'|")]'));

    add('f16_having_probe', 2.0, REGEXP_LIKE(v_norm,
      '(^|[^a-z0-9_])having([^a-z0-9_]|$)[[:space:]]*[0-9]+[[:space:]]*(=|<|>)'));

    add('f17_keyword_density', 1.5, f17_keyword_density(v_norm));

    p_score := v_s;
    p_feat  := v_f;
  END evaluate;

  FUNCTION score_payload (p_in IN VARCHAR2) RETURN NUMBER IS
    v_s NUMBER; v_f VARCHAR2(500);
  BEGIN
    evaluate(p_in, v_s, v_f);
    RETURN v_s;
  END score_payload;

  FUNCTION explain_payload (p_in IN VARCHAR2) RETURN VARCHAR2 IS
    v_s NUMBER; v_f VARCHAR2(500);
  BEGIN
    evaluate(p_in, v_s, v_f);
    RETURN v_f;
  END explain_payload;

  FUNCTION is_malicious (p_in IN VARCHAR2) RETURN NUMBER IS
    v_s NUMBER; v_f VARCHAR2(500);
  BEGIN
    evaluate(p_in, v_s, v_f);
    RETURN CASE WHEN v_s >= c_threshold THEN 1 ELSE 0 END;
  END is_malicious;

  -- ------------------------------------------------------------------ --
  -- audit trail
  -- ------------------------------------------------------------------ --
  PROCEDURE log_event (p_module   IN VARCHAR2,
                       p_raw      IN VARCHAR2,
                       p_score    IN NUMBER   DEFAULT NULL,
                       p_features IN VARCHAR2 DEFAULT NULL,
                       p_verdict  IN NUMBER   DEFAULT NULL) IS
    PRAGMA AUTONOMOUS_TRANSACTION;
    v_s NUMBER         := p_score;
    v_f VARCHAR2(500)  := p_features;
  BEGIN
    IF v_s IS NULL THEN
      evaluate(p_raw, v_s, v_f);
    END IF;
    INSERT INTO sg_audit_log (src_module, raw_input, norm_input,
                              risk_score, features, verdict)
    VALUES (p_module, SUBSTR(p_raw, 1, 1000),
            SUBSTR(normalise(p_raw), 1, 1000),
            v_s, v_f,
            NVL(p_verdict, CASE WHEN v_s >= c_threshold THEN 1 ELSE 0 END));
    COMMIT;
  END log_event;

  FUNCTION inspect (p_module IN VARCHAR2, p_in IN VARCHAR2) RETURN NUMBER IS
    v_s NUMBER; v_f VARCHAR2(500); v_v NUMBER;
  BEGIN
    evaluate(p_in, v_s, v_f);
    v_v := CASE WHEN v_s >= c_threshold THEN 1 ELSE 0 END;
    log_event(p_module, p_in, v_s, v_f, v_v);
    RETURN v_v;
  END inspect;

END sqli_guard;
/

SHOW ERRORS PACKAGE BODY sqli_guard

-- quick smoke test -----------------------------------------------------------
SET SERVEROUTPUT ON
DECLARE
  TYPE t_arr IS TABLE OF VARCHAR2(200);
  v t_arr := t_arr(
    '''  OR 1=1 --',
    'admin''/**/OR/**/ 1=1 --',
    '-1 UNION ALL SELECT NULL, NULL FROM all_tables --',
    '1''; DROP TABLE sg_app_user; --',
    '1'' AND DBMS_LOCK.SLEEP(5) --',
    '%27%20OR%201%3D1%20--',
    '{"$ne": null}',
    'Michael O''Brien',
    'wireless mouse',
    '21/07/1998');
BEGIN
  FOR i IN 1 .. v.COUNT LOOP
    DBMS_OUTPUT.PUT_LINE(RPAD(SUBSTR(v(i), 1, 46), 48)
      || ' score=' || LPAD(TO_CHAR(sqli_guard.score_payload(v(i)), '990.9'), 6)
      || '  verdict=' || sqli_guard.is_malicious(v(i))
      || '  [' || NVL(sqli_guard.explain_payload(v(i)), '-') || ']');
  END LOOP;
END;
/
