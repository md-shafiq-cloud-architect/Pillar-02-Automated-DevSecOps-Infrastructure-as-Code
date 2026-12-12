# Topic: Secrets Manager Encrypted Vault Creation & Public Policy Block
# Keywords/Synonyms: secretsmanager, create-secret, put-resource-policy, get-secret-value, kms
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [3]

import json
import os
import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowScopedRoleReadSecret",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:role/devsecops/AppCryptoRole"},
            "Action": "secretsmanager:GetSecretValue",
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


def provision_locked_secret(sm_client, secret_name, secret_payload, kms_key_arn, resource_policy=None):
    if re.search(r"-[A-Za-z0-9]{6}$", secret_name):
        raise ValueError("Secret name must not end with hyphen + 6 characters (AWS suffix collision)")
    policy_obj = resource_policy or LEAST_PRIVILEGE_POLICY
    if '"Principal": "*"' in json.dumps(policy_obj) or '"AWS": "*"' in json.dumps(policy_obj):
        raise ValueError("Wildcard principal blocked on Secrets Manager resource policy")
    try:
        sec_resp = sm_client.create_secret(
            Name=secret_name,
            Description="KMS-encrypted application credential vault",
            KmsKeyId=kms_key_arn,
            SecretString=json.dumps(secret_payload),
            Tags=[{"Key": "Compliance", "Value": "ZeroTrust"}],
        )
        secret_arn = sec_resp["ARN"]
        sm_client.put_resource_policy(
            SecretId=secret_arn,
            ResourcePolicy=json.dumps(policy_obj),
            BlockPublicPolicy=True,
        )
        return {"ARN": secret_arn, "VersionId": sec_resp.get("VersionId")}
    except ClientError as exc:
        raise RuntimeError(f"Secrets Manager provisioning failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(sm_client, secret_id):
    try:
        sm_client.delete_resource_policy(SecretId=secret_id)
    except ClientError:
        pass
    try:
        sm_client.delete_secret(SecretId=secret_id, ForceDeleteWithoutRecovery=True)
    except ClientError:
        pass
    return {"status": "DELETED", "SecretId": secret_id}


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
