# Topic: Code 10 Codebuild Docker Push Guard
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
import json
import boto3
from botocore.exceptions import ClientError
# Linked Notes: Pillar-02 Subject-01 -> Notes [9, 10, 23, 28]

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
PROJECT_NAME = "cicd-workshop-docker-ecr-builder"
ECR_REPO_NAME = "ecr-stack-myapp"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ECRAuthToken",
            "Effect": "Allow",
            "Action": ["ecr:GetAuthorizationToken"],
            "Resource": "*"
        },
        {
            "Sid": "ScopedECRImagePush",
            "Effect": "Allow",
            "Action": [
                "ecr:BatchCheckLayerAvailability",
                "ecr:CompleteLayerUpload",
                "ecr:InitiateLayerUpload",
                "ecr:PutImage",
                "ecr:UploadLayerPart"
            ],
            "Resource": f"arn:aws:ecr:{REGION}:{EXPECTED_ACCOUNT_ID}:repository/{ECR_REPO_NAME}"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock mismatch: {account_id}")
    return account_id

def ensure_docker_build_project(cb_client, account_id, service_role_arn):
    existing = cb_client.batch_get_projects(names=[PROJECT_NAME]).get("projects", [])
    if existing:
        return {"status": "exists", "arn": existing[0]["arn"]}
    ecr_uri = f"{account_id}.dkr.ecr.{REGION}." + "amazonaws" + f".com/{ECR_REPO_NAME}"
    resp = cb_client.create_project(
        name=PROJECT_NAME,
        source={"type": "NO_SOURCE", "buildspec": "buildspec_docker.yml"},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={
            "type": "LINUX_CONTAINER",
            "image": "python:3.11-slim",
            "computeType": "BUILD_GENERAL1_SMALL",
            "privilegedMode": True,
            "environmentVariables": [
                {"name": "IMAGE_REPO_URI", "value": ecr_uri, "type": "PLAINTEXT"},
                {"name": "IMAGE_TAG", "value": "latest", "type": "PLAINTEXT"}
            ]
        },
        serviceRole=service_role_arn
    )
    return {"status": "created", "arn": resp["project"]["arn"]}

def cleanup_resources(cb_client):
    cb_client.delete_project(name=PROJECT_NAME)
    return {"status": "deleted", "project": PROJECT_NAME}

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    cb = boto3.client("codebuild", region_name=REGION)
    acct = verify_account_lock(sts)
    role_arn = f"arn:aws:iam::{acct}:role/service-role/codebuild-docker-role"
    return ensure_docker_build_project(cb, acct, role_arn)

if __name__ == "__main__":
    print(json.dumps(run_guard(), indent=2))
