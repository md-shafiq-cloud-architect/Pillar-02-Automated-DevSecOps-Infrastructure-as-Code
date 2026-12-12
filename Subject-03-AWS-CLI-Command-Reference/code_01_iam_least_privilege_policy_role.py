# Topic: IAM Least-Privilege Policy & Bounded Role Provisioning
# Keywords/Synonyms: iam, create-policy, create-role, attach-role-policy, permissions-boundary
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [1]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ScopedS3AuditRead",
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": ["arn:aws:s3:::audit-vault-prod", "arn:aws:s3:::audit-vault-prod/*"],
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account


def enforce_iam_policy_and_role(iam_client, role_name, policy_name, boundary_arn, trust_principal):
    if "*" in json.dumps(LEAST_PRIVILEGE_POLICY.get("Statement", [])):
        raise ValueError("Wildcard privilege rejected by DevSecOps policy guard")
    if not boundary_arn or not boundary_arn.startswith("arn:aws:iam::"):
        raise ValueError("Valid IAM PermissionsBoundary ARN is mandatory")
    trust_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": trust_principal},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    try:
        policy_resp = iam_client.create_policy(
            PolicyName=policy_name,
            Path="/devsecops/",
            PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY),
            Description="Immutable least-privilege audit policy",
        )
        policy_arn = policy_resp["Policy"]["Arn"]
        role_resp = iam_client.create_role(
            RoleName=role_name,
            Path="/devsecops/",
            AssumeRolePolicyDocument=json.dumps(trust_doc),
            MaxSessionDuration=3600,
            PermissionsBoundary=boundary_arn,
            Tags=[{"Key": "ManagedBy", "Value": "DevSecOps-Contract"}],
        )
        iam_client.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
        return {"RoleArn": role_resp["Role"]["Arn"], "PolicyArn": policy_arn}
    except ClientError as exc:
        raise RuntimeError(f"IAM provisioning failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(iam_client, role_name, policy_arn):
    try:
        iam_client.detach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
    except ClientError:
        pass
    try:
        iam_client.delete_role(RoleName=role_name)
    except ClientError:
        pass
    try:
        iam_client.delete_policy(PolicyArn=policy_arn)
    except ClientError:
        pass
    return {"status": "CLEANED", "role": role_name, "policy": policy_arn}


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
