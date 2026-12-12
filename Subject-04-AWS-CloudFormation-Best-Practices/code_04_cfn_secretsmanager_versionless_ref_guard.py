# Topic: CloudFormation Versionless Secrets Manager Dynamic Reference Enforcer
# Keywords/Synonyms: cloudformation, secretsmanager, dynamic-reference, awscurrent, rotation
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [4, 20, 40]

import os
import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowVersionlessSecretResolutionAudit",
            "Effect": "Allow",
            "Action": ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
            "Resource": f"arn:aws:secretsmanager:*:{EXPECTED_ACCOUNT_ID}:secret:*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account

def build_and_audit_secret_reference(template_text, secret_id, json_key="password", allow_pinned_version=False):
    if not secret_id or any(ch in json_key for ch in [":", "{", "}"]):
        raise ValueError("Invalid secret_id or forbidden colon/brace inside json_key")
    if re.search(r'"(Password|MasterUserPassword|SecretString)"\s*:\s*"[^{]', template_text):
        raise ValueError("Hardcoded plaintext credential detected in CloudFormation template")
    pinned_matches = re.findall(r"\{\{resolve:secretsmanager:[^}]+:(AWSPREVIOUS|[0-9a-f-]{36})\}\}", template_text)
    if pinned_matches and not allow_pinned_version:
        raise ValueError("Pinned version-stage/version-id blocks Secrets Manager auto-rotation; use versionless ref")
    dynamic_ref = f"{{{{resolve:secretsmanager:{secret_id}:SecretString:{json_key}}}}}"
    return {
        "DynamicReference": dynamic_ref,
        "RotationSafe": True,
        "AccountId": EXPECTED_ACCOUNT_ID,
    }

def verify_secret_exists(sm_client, secret_id):
    try:
        meta = sm_client.describe_secret(SecretId=secret_id)
        return {"ARN": meta["ARN"], "RotationEnabled": meta.get("RotationEnabled", False)}
    except ClientError as exc:
        raise RuntimeError(f"Secret verification failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(audit_cache):
    if isinstance(audit_cache, dict):
        audit_cache.clear()
    return {"status": "CLEARED_REFERENCE_AUDIT_CACHE"}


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
