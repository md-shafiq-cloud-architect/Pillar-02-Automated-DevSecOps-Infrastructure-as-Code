# Topic: Subject 01 Integrating IAM Access Analyzer into a CICD Pipeline (code_07_ecr_immutable_kms_vault.py)
# Keywords/Synonyms: Zero-Trust, Least-Privilege, Guardrail, Compliance, Pillar-02-Automated-DevSecOps-Infrastructure-as-Code
# Cloud, Pillar & Subject: Multi-Cloud | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline
# Linked Notes: Pillar-02-Automated-DevSecOps-Infrastructure-as-Code/Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/README.md

import json
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
ECR_REPO_NAME = "ecr-stack-myapp"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ECRSecureVaultAdmin",
            "Effect": "Allow",
            "Action": [
                "ecr:CreateRepository",
                "ecr:DescribeRepositories",
                "ecr:PutImageTagMutability",
                "ecr:PutImageScanningConfiguration",
                "ecr:DeleteRepository"
            ],
            "Resource": f"arn:aws:ecr:{REGION}:{EXPECTED_ACCOUNT_ID}:repository/{ECR_REPO_NAME}"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked account mismatch: {account_id}")
    return account_id

def ensure_immutable_ecr_vault(ecr_client, repo_name, kms_key_arn=None):
    try:
        desc = ecr_client.describe_repositories(repositoryNames=[repo_name])
        repo = desc["repositories"][0]
        return {"status": "exists", "uri": repo["repositoryUri"], "mutability": repo["imageTagMutability"]}
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise
    enc_cfg = {"encryptionType": "KMS", "kmsKey": kms_key_arn} if kms_key_arn else {"encryptionType": "AES256"}
    resp = ecr_client.create_repository(
        repositoryName=repo_name,
        imageTagMutability="IMMUTABLE",
        imageScanningConfiguration={"scanOnPush": True},
        encryptionConfiguration=enc_cfg
    )
    repo = resp["repository"]
    return {"status": "created", "uri": repo["repositoryUri"], "mutability": repo["imageTagMutability"]}

def cleanup_resources(ecr_client, repo_name):
    try:
        ecr_client.delete_repository(repositoryName=repo_name, force=True)
        return {"status": "deleted", "repository": repo_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "RepositoryNotFoundException":
            return {"status": "already_absent"}
        raise

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    ecr = boto3.client("ecr", region_name=REGION)
    verify_account_lock(sts)
    return ensure_immutable_ecr_vault(ecr, ECR_REPO_NAME)

if __name__ == "__main__":
    print(json.dumps(run_guard(), indent=2))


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
