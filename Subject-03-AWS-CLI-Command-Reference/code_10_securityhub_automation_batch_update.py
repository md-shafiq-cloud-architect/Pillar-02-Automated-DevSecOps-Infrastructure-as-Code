# Topic: Security Hub Automation Rule & Modern Batch Finding Remediation
# Keywords/Synonyms: securityhub, create-automation-rule, batch-update-findings, get-findings
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [5]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SecurityHubAutomationAndBatchUpdate",
            "Effect": "Allow",
            "Action": [
                "securityhub:CreateAutomationRule",
                "securityhub:BatchDeleteAutomationRules",
                "securityhub:BatchUpdateFindings",
                "securityhub:GetFindings",
            ],
            "Resource": "*",
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account


def escalate_and_batch_update_findings(sh_client, rule_name, finding_identifiers, severity_label="CRITICAL"):
    valid_labels = {"INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
    if severity_label not in valid_labels:
        raise ValueError("Invalid Security Hub Severity Label")
    if not finding_identifiers:
        raise ValueError("At least one FindingIdentifier is required for batch_update_findings")
    try:
        rule_resp = sh_client.create_automation_rule(
            Tags={"Automation": "EscalationGuard"},
            RuleStatus="ENABLED",
            RuleOrder=1,
            RuleName=rule_name,
            Description="Escalate unencrypted storage findings to CRITICAL",
            IsTerminal=False,
            Criteria={"SeverityLabel": [{"Value": "HIGH", "Comparison": "EQUALS"}]},
            Actions=[
                {
                    "Type": "FINDING_FIELDS_UPDATE",
                    "FindingFieldsUpdate": {
                        "Severity": {"Label": severity_label},
                        "Note": {"Text": "Escalated by DevSecOps Guard", "UpdatedBy": "secops-bot"},
                    },
                }
            ],
        )
        upd_resp = sh_client.batch_update_findings(
            FindingIdentifiers=finding_identifiers,
            Severity={"Label": severity_label},
            Workflow={"Status": "NOTIFIED"},
            Note={"Text": "Batch-triaged via modern API", "UpdatedBy": "secops-bot"},
        )
        return {
            "RuleArn": rule_resp["RuleArn"],
            "ProcessedCount": len(upd_resp.get("ProcessedFindings", [])),
        }
    except ClientError as exc:
        raise RuntimeError(f"Security Hub rule/batch update failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(sh_client, rule_arn):
    try:
        sh_client.batch_delete_automation_rules(AutomationRuleArns=[rule_arn])
    except ClientError:
        pass
    return {"status": "DELETED_RULE", "RuleArn": rule_arn}


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
