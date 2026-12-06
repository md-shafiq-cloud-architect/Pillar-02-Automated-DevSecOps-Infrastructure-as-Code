# Topic: Code 05 Cicd Policy Validator Gate
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
import json
import boto3
from botocore.exceptions import ClientError
# Linked Notes: Pillar-02 Subject-01 -> Notes [2, 5]

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AccessAnalyzerValidatePolicyOnly",
            "Effect": "Allow",
            "Action": ["access-analyzer:ValidatePolicy"],
            "Resource": "*"
        }
    ]
}

SAMPLE_CANDIDATE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ScopedS3ArtifactAccess",
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject"],
            "Resource": "arn:aws:s3:::cicd-workshop-artifacts-123456789012/*"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {account_id}")
    return account_id

def validate_iam_policy_gate(aa_client, policy_doc, policy_type="IDENTITY_POLICY"):
    paginator = aa_client.get_paginator("validate_policy")
    findings = []
    for page in paginator.paginate(
        policyDocument=json.dumps(policy_doc),
        policyType=policy_type,
        locale="EN"
    ):
        findings.extend(page.get("findings", []))
    blocking = [f for f in findings if f.get("findingType") in ("ERROR", "SECURITY_WARNING")]
    if blocking:
        raise ValueError(f"CI/CD Gate Blocked Policy: {len(blocking)} critical findings")
    return {"gate": "PASSED", "total_findings": len(findings), "blocking": 0}

def cleanup_resources():
    return {"status": "clean", "note": "Stateless CI/CD policy validation gate"}

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    aa = boto3.client("accessanalyzer", region_name=REGION)
    verify_account_lock(sts)
    return validate_iam_policy_gate(aa, SAMPLE_CANDIDATE_POLICY)

if __name__ == "__main__":
    print(json.dumps(run_guard(), indent=2))
