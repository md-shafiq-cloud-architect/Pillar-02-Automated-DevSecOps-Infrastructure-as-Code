# Topic: Code 04 Iam Access Analyzer Guard
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
import json
import uuid
import boto3
# Linked Notes: Pillar-02 Subject-01 -> Notes [2, 5]
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
ANALYZER_NAME = "cicd-account-access-analyzer"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AccessAnalyzerLifecycle",
            "Effect": "Allow",
            "Action": [
                "access-analyzer:CreateAnalyzer",
                "access-analyzer:GetAnalyzer",
                "access-analyzer:ListAnalyzers",
                "access-analyzer:DeleteAnalyzer",
                "iam:CreateServiceLinkedRole"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked account mismatch: {account_id}")
    return account_id

def ensure_access_analyzer(aa_client, analyzer_name):
    paginator = aa_client.get_paginator("list_analyzers")
    for page in paginator.paginate(type="ACCOUNT"):
        for item in page.get("analyzers", []):
            if item["name"] == analyzer_name:
                return {"status": "active", "arn": item["arn"]}
    resp = aa_client.create_analyzer(
        analyzerName=analyzer_name,
        type="ACCOUNT",
        clientToken=str(uuid.uuid4())
    )
    return {"status": "created", "arn": resp["arn"]}

def cleanup_resources(aa_client, analyzer_name):
    try:
        aa_client.delete_analyzer(analyzerName=analyzer_name, clientToken=str(uuid.uuid4()))
        return {"status": "deleted", "analyzer": analyzer_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"status": "already_absent"}
        raise

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    aa = boto3.client("accessanalyzer", region_name=REGION)
    verify_account_lock(sts)
    return ensure_access_analyzer(aa, ANALYZER_NAME)

if __name__ == "__main__":
    print(json.dumps(run_guard(), indent=2))
