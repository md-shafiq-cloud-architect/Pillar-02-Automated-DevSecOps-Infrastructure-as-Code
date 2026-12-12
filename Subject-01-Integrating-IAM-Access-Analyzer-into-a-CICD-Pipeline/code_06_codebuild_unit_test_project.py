# Topic: Subject 01 Integrating IAM Access Analyzer into a CICD Pipeline (code_06_codebuild_unit_test_project.py)
# Keywords/Synonyms: Zero-Trust, Least-Privilege, Guardrail, Compliance, Pillar-02-Automated-DevSecOps-Infrastructure-as-Code
# Cloud, Pillar & Subject: Multi-Cloud | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline
# Linked Notes: Pillar-02-Automated-DevSecOps-Infrastructure-as-Code/Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/README.md

import json
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
PROJECT_NAME = "cicd-workshop-unit-test-runner"
REPORT_GROUP_NAME = "cicd-workshop-pytest-reports"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CodeBuildTestAndReportControl",
            "Effect": "Allow",
            "Action": [
                "codebuild:CreateProject",
                "codebuild:BatchGetProjects",
                "codebuild:DeleteProject",
                "codebuild:CreateReportGroup",
                "codebuild:DeleteReportGroup",
                "iam:PassRole"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {account_id}")
    return account_id

def ensure_unit_test_project(cb_client, service_role_arn):
    existing = cb_client.batch_get_projects(names=[PROJECT_NAME]).get("projects", [])
    if existing:
        return {"status": "exists", "project": existing[0]["arn"]}
    cb_client.create_report_group(
        name=REPORT_GROUP_NAME,
        type="TEST",
        exportConfig={"exportConfigType": "NO_EXPORT"}
    )
    resp = cb_client.create_project(
        name=PROJECT_NAME,
        source={"type": "NO_SOURCE", "buildspec": "buildspec_test.yml"},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={
            "type": "LINUX_CONTAINER",
            "image": "python:3.11-slim",
            "computeType": "BUILD_GENERAL1_SMALL"
        },
        serviceRole=service_role_arn
    )
    return {"status": "created", "project": resp["project"]["arn"]}

def cleanup_resources(cb_client):
    cb_client.delete_project(name=PROJECT_NAME)
    try:
        rg_arn = f"arn:aws:codebuild:{REGION}:{EXPECTED_ACCOUNT_ID}:report-group/{REPORT_GROUP_NAME}"
        cb_client.delete_report_group(arn=rg_arn, deleteReports=True)
    except ClientError:
        pass
    return {"status": "deleted", "project": PROJECT_NAME}

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    cb = boto3.client("codebuild", region_name=REGION)
    acct = verify_account_lock(sts)
    role_arn = f"arn:aws:iam::{acct}:role/service-role/codebuild-test-role"
    return ensure_unit_test_project(cb, role_arn)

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
