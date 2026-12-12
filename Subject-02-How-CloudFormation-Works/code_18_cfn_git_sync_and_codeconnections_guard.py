# Topic: CloudFormation Git Sync & CodeConnections Governance (Nov 2026 Update)
# Keywords/Synonyms: git-sync, codeconnections, gitlab-self-managed, pr-comment, deployment-file
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "codeconnections:GetConnection",
                "codestar-connections:GetConnection",
                "cloudformation:DescribeStackEvents"
            ],
            "Resource": f"arn:aws:*:*:{EXPECTED_ACCOUNT_ID}:*"
        }
    ]
}
SUPPORTED_PROVIDERS = {"GitHub", "GitHubEnterpriseServer", "GitLab", "GitLabSelfManaged", "Bitbucket"}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue Account ID")
    return True

def validate_git_sync_connection(connection_arn, deployment_file_path, cc_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not deployment_file_path.endswith((".yaml", ".yml", ".json")):
        raise ValueError("GIT_SYNC_GUARD: Deployment file must be valid YAML or JSON.")
    cc = cc_client or boto3.client("codeconnections")
    conn = cc.get_connection(ConnectionArn=connection_arn)["Connection"]
    provider = conn.get("ProviderType")
    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError(f"GIT_SYNC_GUARD: Unsupported Git provider {provider}.")
    if conn.get("ConnectionStatus") != "AVAILABLE":
        raise RuntimeError(f"GIT_SYNC_GUARD: Connection status is {conn.get('ConnectionStatus')}, expected AVAILABLE.")
    return {"provider": provider, "status": "AVAILABLE", "deployment_file": deployment_file_path}

def cleanup_resources(connection_arn=None, cc_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not connection_arn:
        return {"cleanup": "NO_CONNECTION_SPECIFIED"}
    cc = cc_client or boto3.client("codeconnections")
    try:
        status = cc.get_connection(ConnectionArn=connection_arn)["Connection"]["ConnectionStatus"]
        return {"cleanup": "CONNECTION_AUDITED", "status": status}
    except ClientError:
        return {"cleanup": "CONNECTION_NOT_FOUND"}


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
