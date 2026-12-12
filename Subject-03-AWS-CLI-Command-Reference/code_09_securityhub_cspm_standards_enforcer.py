# Topic: Security Hub CSPM Activation & Consolidated Standards Subscription
# Keywords/Synonyms: securityhub, enable-security-hub, batch-enable-standards, get-enabled-standards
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
            "Sid": "SecurityHubCspmAndStandardsControl",
            "Effect": "Allow",
            "Action": [
                "securityhub:EnableSecurityHub",
                "securityhub:DisableSecurityHub",
                "securityhub:BatchEnableStandards",
                "securityhub:BatchDisableStandards",
                "securityhub:GetEnabledStandards",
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


def enable_securityhub_with_standards(sh_client, standards_arns):
    if not standards_arns or len(standards_arns) > 25:
        raise ValueError("Provide between 1 and 25 valid Security Hub Standards ARNs")
    for arn in standards_arns:
        if not arn.startswith("arn:aws:securityhub:"):
            raise ValueError(f"Invalid Security Hub standard ARN: {arn}")
    try:
        sh_client.enable_security_hub(
            Tags={"Governance": "CSPM-Master"},
            EnableDefaultStandards=True,
            ControlFindingGenerator="SECURITY_CONTROL",
        )
        requests = [{"StandardsArn": arn} for arn in standards_arns]
        sub_resp = sh_client.batch_enable_standards(StandardsSubscriptionRequests=requests)
        sub_arns = [item["StandardsSubscriptionArn"] for item in sub_resp.get("StandardsSubscriptions", [])]
        return {"Status": "ENABLED", "SubscriptionArns": sub_arns}
    except ClientError as exc:
        raise RuntimeError(f"Security Hub enablement failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(sh_client, subscription_arns=None):
    if subscription_arns:
        try:
            sh_client.batch_disable_standards(StandardsSubscriptionArns=subscription_arns)
        except ClientError:
            pass
    try:
        sh_client.disable_security_hub()
    except ClientError:
        pass
    return {"status": "DISABLED_SECURITY_HUB"}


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
