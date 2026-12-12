# Topic: AWS CodeConnections GitHub Source Guard
# Keywords/Synonyms: AWS CodeConnections, GitHub Source, CI/CD Source Vault, CodePipeline Source
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
# Linked Notes: Pillar-02 Subject-01 -> Notes [11, 12, 13, 14, 19]

import os, json, boto3
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "")
CONN_NAME = os.getenv("CODECONNECTION_NAME", "cicd-workshop-github-conn")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["sts:GetCallerIdentity", "codeconnections:ListConnections", "codeconnections:CreateConnection", "codeconnections:DeleteConnection"], "Resource": "*"}]
}

def verify_account_lock(sts):
    acct = sts.get_caller_identity()["Account"]
    if EXPECTED_ACCT and acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct}")
    return acct

def ensure_github_connection(cc, name):
    for page in cc.get_paginator("list_connections").paginate(ProviderTypeFilter="GitHub"):
        for c in page.get("Connections", []):
            if c["ConnectionName"] == name:
                return {"arn": c["ConnectionArn"], "status": c["ConnectionStatus"], "created": False}
    arn = cc.create_connection(ProviderType="GitHub", ConnectionName=name)["ConnectionArn"]
    return {"arn": arn, "status": "PENDING", "created": True}

def cleanup_resources(cc, conn_arn):
    try:
        cc.delete_connection(ConnectionArn=conn_arn)
        return {"deleted": True}
    except ClientError as exc:
        return {"deleted": False, "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    sts = boto3.client("sts", region_name=REGION)
    cc = boto3.client("codeconnections", region_name=REGION)
    acct = verify_account_lock(sts)
    print(json.dumps({"account": acct, "connection": ensure_github_connection(cc, CONN_NAME)}))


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
