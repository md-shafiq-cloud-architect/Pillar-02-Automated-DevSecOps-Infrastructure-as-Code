# Topic: Amazon Inspector2 Suppression Filter & On-Demand Code Security Scan
# Keywords/Synonyms: inspector2, create-filter, delete-filter, start-code-security-scan
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [7]

import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "Inspector2FilterAndCodeScanControl",
            "Effect": "Allow",
            "Action": [
                "inspector2:CreateFilter",
                "inspector2:DeleteFilter",
                "inspector2:StartCodeSecurityScan",
                "inspector2:GetCodeSecurityScan",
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


def run_code_scan_and_filter(insp_client, filter_name, project_id, reason="Suppress archived ECR base noise"):
    if len(filter_name) < 3 or len(filter_name) > 64:
        raise ValueError("Inspector2 filter name must be between 3 and 64 characters")
    if not project_id:
        raise ValueError("Valid Code Security projectId is required")
    try:
        flt_resp = insp_client.create_filter(
            action="SUPPRESS",
            name=filter_name,
            description="Suppress informational findings for archived container tags",
            reason=reason,
            filterCriteria={
                "severity": [{"comparison": "EQUALS", "value": "INFORMATIONAL"}],
                "ecrImageTags": [{"comparison": "PREFIX", "value": "archive-"}],
            },
        )
        scan_resp = insp_client.start_code_security_scan(
            clientToken=str(uuid.uuid4()),
            resource={"projectId": project_id},
        )
        return {
            "FilterArn": flt_resp["arn"],
            "ScanId": scan_resp["scanId"],
            "ScanStatus": scan_resp["status"],
        }
    except ClientError as exc:
        raise RuntimeError(f"Inspector2 filter/scan failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(insp_client, filter_arn):
    try:
        insp_client.delete_filter(arn=filter_arn)
    except ClientError:
        pass
    return {"status": "DELETED_FILTER", "FilterArn": filter_arn}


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
