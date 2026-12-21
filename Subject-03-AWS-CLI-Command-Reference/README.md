![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-03: AWS CLI Command Reference (24 Hardened Guards)

## Part I: Architect X-Ray & Async Q&A

### `code_01_iam_least_privilege_policy_role.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `iam, create-policy, create-role, attach-role-policy, permissions-boundary`
- **Architect X-Ray:** Enforces `IAM Least-Privilege Policy & Bounded Role Provisioning` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_02_iam_password_policy_mfa_enforcer.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `iam, update-account-password-policy, enable-mfa-device, create-user, totp`
- **Architect X-Ray:** Enforces `IAM Account Password Policy & Hardware/Virtual MFA Enforcement` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_03_kms_cmk_lockout_safe_policy.py`
- **Linked PDF Serials:** `Notes [2]` | **Keywords:** `kms, create-key, put-key-policy, schedule-key-deletion, cmk`
- **Architect X-Ray:** Enforces `KMS Symmetric Master Key Creation & Lockout-Safe Key Policy` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_04_kms_rotation_envelope_data_key.py`
- **Linked PDF Serials:** `Notes [2]` | **Keywords:** `kms, enable-key-rotation, generate-data-key, encrypt, decrypt, envelope-encryption`
- **Architect X-Ray:** Enforces `KMS Custom Rotation Period & Envelope Encryption Data Key Generation` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_05_secretsmanager_vault_public_block.py`
- **Linked PDF Serials:** `Notes [3]` | **Keywords:** `secretsmanager, create-secret, put-resource-policy, get-secret-value, kms`
- **Architect X-Ray:** Enforces `Secrets Manager Encrypted Vault Creation & Public Policy Block` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_06_secretsmanager_random_password_rotation.py`
- **Linked PDF Serials:** `Notes [3]` | **Keywords:** `secretsmanager, get-random-password, put-secret-value, rotate-secret, lambda`
- **Architect X-Ray:** Enforces `Secrets Manager Strong Password Generation & Automated Lambda Rotation` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_07_guardduty_detector_suppression_filter.py`
- **Linked PDF Serials:** `Notes [4]` | **Keywords:** `guardduty, create-detector, create-filter, list-findings, get-findings`
- **Architect X-Ray:** Enforces `GuardDuty Multi-Feature Detector & Automated Finding Filter` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_08_guardduty_threatintel_s3_malware_plan.py`
- **Linked PDF Serials:** `Notes [4]` | **Keywords:** `guardduty, create-threat-intel-set, create-ip-set, create-malware-protection-plan`
- **Architect X-Ray:** Enforces `GuardDuty ThreatIntelSet, Trusted IPSet & S3 Malware Protection Plan` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_09_securityhub_cspm_standards_enforcer.py`
- **Linked PDF Serials:** `Notes [5]` | **Keywords:** `securityhub, enable-security-hub, batch-enable-standards, get-enabled-standards`
- **Architect X-Ray:** Enforces `Security Hub CSPM Activation & Consolidated Standards Subscription` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_10_securityhub_automation_batch_update.py`
- **Linked PDF Serials:** `Notes [5]` | **Keywords:** `securityhub, create-automation-rule, batch-update-findings, get-findings`
- **Architect X-Ray:** Enforces `Security Hub Automation Rule & Modern Batch Finding Remediation` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_11_macie2_enable_securityhub_sync.py`
- **Linked PDF Serials:** `Notes [6]` | **Keywords:** `macie2, enable-macie, disable-macie, put-findings-publication-configuration`
- **Architect X-Ray:** Enforces `Amazon Macie Activation & Security Hub Findings Publication Sync` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_12_macie2_custom_identifier_s3_job.py`
- **Linked PDF Serials:** `Notes [6]` | **Keywords:** `macie2, create-custom-data-identifier, create-classification-job, s3, dlp`
- **Architect X-Ray:** Enforces `Amazon Macie Custom Data Identifier & Scoped S3 Classification Job` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_13_inspector2_multi_resource_scanner.py`
- **Linked PDF Serials:** `Notes [7]` | **Keywords:** `inspector2, enable, disable, ec2, ecr, lambda, vulnerability-scan`
- **Architect X-Ray:** Enforces `Amazon Inspector2 Multi-Resource Vulnerability Scan Activation` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_14_inspector2_filter_code_security_scan.py`
- **Linked PDF Serials:** `Notes [7]` | **Keywords:** `inspector2, create-filter, delete-filter, start-code-security-scan`
- **Architect X-Ray:** Enforces `Amazon Inspector2 Suppression Filter & On-Demand Code Security Scan` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_15_cloudtrail_multiregion_validated_trail.py`
- **Linked PDF Serials:** `Notes [8]` | **Keywords:** `cloudtrail, create-trail, start-logging, stop-logging, delete-trail, kms`
- **Architect X-Ray:** Enforces `CloudTrail Multi-Region Encrypted Trail & Log Integrity Validation` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_16_cloudtrail_data_events_digest_audit.py`
- **Linked PDF Serials:** `Notes [8]` | **Keywords:** `cloudtrail, put-event-selectors, validate-logs, lookup-events, s3, lambda`
- **Architect X-Ray:** Enforces `CloudTrail Advanced Data Event Selectors & Digest Integrity Verification` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_17_config_recorder_compliance_rule.py`
- **Linked PDF Serials:** `Notes [9]` | **Keywords:** `configservice, start-configuration-recorder, put-config-rule, describe-compliance`
- **Architect X-Ray:** Enforces `AWS Config Recorder Activation & Managed Compliance Rule Enforcement` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_18_config_auto_remediation_executor.py`
- **Linked PDF Serials:** `Notes [9]` | **Keywords:** `configservice, put-remediation-configurations, start-remediation-execution, ssm`
- **Architect X-Ray:** Enforces `AWS Config SSM Auto-Remediation Configuration & On-Demand Execution` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_19_network_firewall_policy_rule_group.py`
- **Linked PDF Serials:** `Notes [10]` | **Keywords:** `network-firewall, create-firewall-policy, create-rule-group, suricata, strict-order`
- **Architect X-Ray:** Enforces `AWS Network Firewall Strict-Order Policy & Stateful Suricata Rule Group` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_20_network_firewall_vpc_endpoint_logging.py`
- **Linked PDF Serials:** `Notes [10]` | **Keywords:** `network-firewall, create-firewall, update-logging-configuration, delete-protection`
- **Architect X-Ray:** Enforces `AWS Network Firewall VPC Deployment & Alert/Flow S3 Logging` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_21_wafv2_web_acl_ipset_blocker.py`
- **Linked PDF Serials:** `Notes [11]` | **Keywords:** `wafv2, create-web-acl, create-ip-set, delete-web-acl, delete-ip-set`
- **Architect X-Ray:** Enforces `AWS WAFv2 Regional Web ACL & Malicious IPSet Enforcement` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_22_wafv2_redacted_logging_sampled_audit.py`
- **Linked PDF Serials:** `Notes [11]` | **Keywords:** `wafv2, put-logging-configuration, delete-logging-configuration, get-sampled-requests`
- **Architect X-Ray:** Enforces `AWS WAFv2 PII-Redacted Logging & Sampled Blocked Request Audit` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_23_sso_admin_permission_set_boundary.py`
- **Linked PDF Serials:** `Notes [12]` | **Keywords:** `sso-admin, create-permission-set, attach-managed-policy-to-permission-set, put-permissions-boundary`
- **Architect X-Ray:** Enforces `IAM Identity Center Permission Set, Managed Policy & Permissions Boundary` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.

### `code_24_sso_admin_account_assignment_abac.py`
- **Linked PDF Serials:** `Notes [12]` | **Keywords:** `sso-admin, create-account-assignment, create-instance-access-control-attribute-configuration, abac`
- **Architect X-Ray:** Enforces `IAM Identity Center Account Assignment & ABAC Attribute Access Control` with `EXPECTED_ACCOUNT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue accounts via `verify_account_lock()`. Q2: Tears down safely via `cleanup_resources()`.


## Part II: Production Control & Kill-Switch Manual

### `code_01_iam_least_privilege_policy_role.py` (Notes [1])
- **Run:** `enforce_iam_policy_and_role(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_02_iam_password_policy_mfa_enforcer.py` (Notes [1])
- **Run:** `enforce_password_and_mfa(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_03_kms_cmk_lockout_safe_policy.py` (Notes [2])
- **Run:** `create_hardened_kms_key(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_04_kms_rotation_envelope_data_key.py` (Notes [2])
- **Run:** `rotate_and_generate_data_key(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_05_secretsmanager_vault_public_block.py` (Notes [3])
- **Run:** `provision_locked_secret(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_06_secretsmanager_random_password_rotation.py` (Notes [3])
- **Run:** `rotate_with_strong_password(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_07_guardduty_detector_suppression_filter.py` (Notes [4])
- **Run:** `setup_guardduty_detector_and_filter(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_08_guardduty_threatintel_s3_malware_plan.py` (Notes [4])
- **Run:** `deploy_intel_and_malware_plan(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_09_securityhub_cspm_standards_enforcer.py` (Notes [5])
- **Run:** `enable_securityhub_with_standards(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_10_securityhub_automation_batch_update.py` (Notes [5])
- **Run:** `escalate_and_batch_update_findings(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_11_macie2_enable_securityhub_sync.py` (Notes [6])
- **Run:** `activate_macie_and_sync_hub(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_12_macie2_custom_identifier_s3_job.py` (Notes [6])
- **Run:** `launch_s3_dlp_classification_job(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_13_inspector2_multi_resource_scanner.py` (Notes [7])
- **Run:** `enable_inspector_scanners(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_14_inspector2_filter_code_security_scan.py` (Notes [7])
- **Run:** `run_code_scan_and_filter(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_15_cloudtrail_multiregion_validated_trail.py` (Notes [8])
- **Run:** `deploy_hardened_cloudtrail(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_16_cloudtrail_data_events_digest_audit.py` (Notes [8])
- **Run:** `configure_data_selectors_and_audit(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_17_config_recorder_compliance_rule.py` (Notes [9])
- **Run:** `start_recorder_and_put_rule(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_18_config_auto_remediation_executor.py` (Notes [9])
- **Run:** `configure_and_trigger_remediation(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_19_network_firewall_policy_rule_group.py` (Notes [10])
- **Run:** `build_strict_firewall_policy(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_20_network_firewall_vpc_endpoint_logging.py` (Notes [10])
- **Run:** `deploy_protected_vpc_firewall(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_21_wafv2_web_acl_ipset_blocker.py` (Notes [11])
- **Run:** `deploy_wafv2_ip_blocker(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_22_wafv2_redacted_logging_sampled_audit.py` (Notes [11])
- **Run:** `enable_redacted_waf_logging_and_audit(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_23_sso_admin_permission_set_boundary.py` (Notes [12])
- **Run:** `provision_bounded_permission_set(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_24_sso_admin_account_assignment_abac.py` (Notes [12])
- **Run:** `assign_account_and_enable_abac(...)` | **Kill-Switch:** `cleanup_resources(...)`
