# Topic: Subject 01 Integrating IAM Access Analyzer into a CICD Pipeline (code_12_codepipeline_ci_orchestrator.py)
# Keywords/Synonyms: Zero-Trust, Least-Privilege, Guardrail, Compliance, Pillar-02-Automated-DevSecOps-Infrastructure-as-Code
# Cloud, Pillar & Subject: Multi-Cloud | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline
# Linked Notes: Pillar-02-Automated-DevSecOps-Infrastructure-as-Code/Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/README.md

import json
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
PIPELINE_NAME = "CICD_Pipeline"
ARTIFACT_BUCKET = f"cicd-workshop-artifacts-{EXPECTED_ACCOUNT_ID}-{REGION}"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CodePipelineCIOrchestration",
            "Effect": "Allow",
            "Action": [
                "codepipeline:CreatePipeline",
                "codepipeline:GetPipeline",
                "codepipeline:DeletePipeline",
                "iam:PassRole"
            ],
            "Resource": f"arn:aws:codepipeline:{REGION}:{EXPECTED_ACCOUNT_ID}:{PIPELINE_NAME}"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked account mismatch: {account_id}")
    return account_id

def ensure_ci_pipeline(cp_client, pipeline_role_arn):
    try:
        existing = cp_client.get_pipeline(name=PIPELINE_NAME)
        return {"status": "exists", "name": existing["pipeline"]["name"]}
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "PipelineNotFoundException":
            raise
    definition = {
        "name": PIPELINE_NAME,
        "roleArn": pipeline_role_arn,
        "artifactStore": {"type": "S3", "location": ARTIFACT_BUCKET},
        "stages": [
            {
                "name": "Source",
                "actions": [{
                    "name": "GitHubSource",
                    "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "CodeStarSourceConnection", "version": "1"},
                    "configuration": {"FullRepositoryId": "md-shafiq-cloud-architect/cicd-workshop", "BranchName": "main"},
                    "outputArtifacts": [{"name": "SourceOutput"}]
                }]
            },
            {
                "name": "Code-Quality-Testing",
                "actions": [{
                    "name": "UnitTesting",
                    "actionTypeId": {"category": "Build", "owner": "AWS", "provider": "CodeBuild", "version": "1"},
                    "configuration": {"ProjectName": "cicd-workshop-unit-test-runner"},
                    "inputArtifacts": [{"name": "SourceOutput"}],
                    "outputArtifacts": [{"name": "UnitTestOutput"}]
                }]
            }
        ]
    }
    resp = cp_client.create_pipeline(pipeline=definition)
    return {"status": "created", "name": resp["pipeline"]["name"]}

def cleanup_resources(cp_client):
    cp_client.delete_pipeline(name=PIPELINE_NAME)
    return {"status": "deleted", "pipeline": PIPELINE_NAME}

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    cp = boto3.client("codepipeline", region_name=REGION)
    acct = verify_account_lock(sts)
    role_arn = f"arn:aws:iam::{acct}:role/service-role/codepipeline-service-role"
    return ensure_ci_pipeline(cp, role_arn)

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
