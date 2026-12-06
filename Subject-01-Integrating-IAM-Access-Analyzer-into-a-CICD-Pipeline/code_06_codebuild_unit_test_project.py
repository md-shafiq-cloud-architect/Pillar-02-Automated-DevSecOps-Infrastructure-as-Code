# Topic: Code 06 Codebuild Unit Test Project
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
import json
import boto3
from botocore.exceptions import ClientError
# Linked Notes: Pillar-02 Subject-01 -> Notes [8, 20, 21]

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
