-- ============================================================================
--  04_access_control.sql
--  Access-control design: least privilege for the application account and
--  separation of duty for the auditor account.
--  Section 1-2 run as SQLIGUARD, section 3 as SYSTEM, section 4 as the new
--  accounts.
-- ============================================================================

-- ---------------------------------------------------------------------------
-- 1. Privileges granted to the application role
--    The application may call the detector and work with application data.
--    It may NOT read the audit trail, and it holds no DDL privilege at all,
--    so a successful piggy-backed DROP cannot execute even if it reaches the
--    parser.
-- ---------------------------------------------------------------------------
GRANT EXECUTE ON sqli_guard             TO sg_app_role;
GRANT SELECT, INSERT, UPDATE ON sg_app_user       TO sg_app_role;
GRANT SELECT ON sg_payload_corpus                 TO sg_app_role;
GRANT EXECUTE ON authenticate_guarded             TO sg_app_role;
GRANT EXECUTE ON authenticate_parameterised       TO sg_app_role;
-- deliberately NOT granted: DELETE on sg_app_user, any right on sg_audit_log

-- ---------------------------------------------------------------------------
-- 2. Privileges granted to the auditor role
--    Read-only on the evidence, no access to live application data.
-- ---------------------------------------------------------------------------
GRANT SELECT ON sg_audit_log       TO sg_auditor_role;
GRANT SELECT ON sg_attack_summary  TO sg_auditor_role;
GRANT SELECT ON sg_eval_result     TO sg_auditor_role;
GRANT SELECT ON sg_latency_result  TO sg_auditor_role;

-- ---------------------------------------------------------------------------
-- 3. Two end-user accounts (run as SYSTEM / a DBA account)
-- ---------------------------------------------------------------------------
-- CONNECT system/<password>@localhost:1521/XEPDB1
--
-- CREATE USER sg_webapp  IDENTIFIED BY "WebApp#2026";
-- CREATE USER sg_auditor IDENTIFIED BY "Audit#2026";
-- GRANT CREATE SESSION TO sg_webapp, sg_auditor;
-- GRANT sg_app_role     TO sg_webapp;
-- GRANT sg_auditor_role TO sg_auditor;

-- ---------------------------------------------------------------------------
-- 4. Verification of the access-control matrix
--    Run each block from the account named in the comment and record the
--    outcome; the expected result is given on the right.
-- ---------------------------------------------------------------------------
-- ---- as SG_WEBAPP --------------------------------------------------------
-- SELECT COUNT(*) FROM sqliguard.sg_app_user;        -- expected: succeeds
-- SELECT sqliguard.sqli_guard.is_malicious(''' OR 1=1 --') FROM dual;
--                                                    -- expected: returns 1
-- SELECT COUNT(*) FROM sqliguard.sg_audit_log;       -- expected: ORA-00942
-- DELETE FROM sqliguard.sg_app_user;                 -- expected: ORA-01031
-- DROP TABLE sqliguard.sg_app_user;                  -- expected: ORA-01031
--
-- ---- as SG_AUDITOR -------------------------------------------------------
-- SELECT COUNT(*) FROM sqliguard.sg_audit_log;       -- expected: succeeds
-- SELECT * FROM sqliguard.sg_attack_summary;         -- expected: succeeds
-- SELECT COUNT(*) FROM sqliguard.sg_app_user;        -- expected: ORA-00942
-- DELETE FROM sqliguard.sg_audit_log;                -- expected: ORA-01031

-- ---------------------------------------------------------------------------
-- 5. Privilege inventory used in the report (run as SQLIGUARD)
-- ---------------------------------------------------------------------------
SELECT grantee, table_name, privilege
FROM   user_tab_privs_made
WHERE  grantee IN ('SG_APP_ROLE', 'SG_AUDITOR_ROLE')
ORDER  BY grantee, table_name, privilege;
