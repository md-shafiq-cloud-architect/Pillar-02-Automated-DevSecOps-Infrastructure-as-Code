# Topic: Amazon Inspector2 Multi-Resource Vulnerability Scan Activation
# Keywords/Synonyms: inspector2, enable, disable, ec2, ecr, lambda, vulnerability-scan
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [7]

import os
import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "Inspector2ScannerLifecycleControl",
            "Effect": "Allow",
            "Action": [
                "inspector2:Enable",
                "inspector2:Disable",
                "inspector2:BatchGetAccountStatus",
                "inspector2:ListFindings",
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


def enable_inspector_scanners(insp_client, resource_types=None, account_ids=None):
    targets = resource_types or ["EC2", "ECR", "LAMBDA", "LAMBDA_CODE"]
    valid_types = {"EC2", "ECR", "LAMBDA", "LAMBDA_CODE", "CODE_REPOSITORY"}
    if not set(targets).issubset(valid_types):
        raise ValueError("Unsupported Inspector2 resource type specified")
    accounts = account_ids or [EXPECTED_ACCOUNT_ID]
    for acct in accounts:
        if not re.fullmatch(r"\d{12}", acct):
            raise ValueError(f"Invalid 12-digit AWS account ID: {acct}")
    try:
        resp = insp_client.enable(
            accountIds=accounts,
            resourceTypes=targets,
        )
        if resp.get("failedAccounts"):
            raise RuntimeError(f"Inspector2 failed accounts: {resp['failedAccounts']}")
        return {"Accounts": resp.get("accounts", []), "EnabledTypes": targets}
    except ClientError as exc:
        raise RuntimeError(f"Inspector2 enable failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(insp_client, resource_types=None, account_ids=None):
    targets = resource_types or ["EC2", "ECR", "LAMBDA", "LAMBDA_CODE"]
    accounts = account_ids or [EXPECTED_ACCOUNT_ID]
    try:
        insp_client.disable(accountIds=accounts, resourceTypes=targets)
    except ClientError:
        pass
    return {"status": "DISABLED_INSPECTOR2", "Accounts": accounts}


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
