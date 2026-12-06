# Topic: Code 08 Ecr Lifecycle Cleanup Policy
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
import json
import boto3
from botocore.exceptions import ClientError
# Linked Notes: Pillar-02 Subject-01 -> Notes [22]

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
ECR_REPO_NAME = "ecr-stack-myapp"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ECRLifecyclePolicyOnly",
            "Effect": "Allow",
            "Action": [
                "ecr:PutLifecyclePolicy",
                "ecr:GetLifecyclePolicy",
                "ecr:DeleteLifecyclePolicy"
            ],
            "Resource": f"arn:aws:ecr:{REGION}:{EXPECTED_ACCOUNT_ID}:repository/{ECR_REPO_NAME}"
        }
    ]
}

LIFECYCLE_RULES = {
    "rules": [
        {
            "rulePriority": 1,
            "description": "Expire untagged images older than 7 days",
            "selection": {"tagStatus": "untagged", "countType": "sinceImagePushed", "countUnit": "days", "countNumber": 7},
            "action": {"type": "expire"}
        },
        {
            "rulePriority": 2,
            "description": "Keep only last 10 tagged production images",
            "selection": {"tagStatus": "tagged", "tagPrefixList": ["v", "prod"], "countType": "imageCountMoreThan", "countNumber": 10},
            "action": {"type": "expire"}
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock mismatch: {account_id}")
    return account_id

def apply_ecr_lifecycle_policy(ecr_client, repo_name):
    resp = ecr_client.put_lifecycle_policy(
        repositoryName=repo_name,
        lifecyclePolicyText=json.dumps(LIFECYCLE_RULES)
    )
    return {"status": "applied", "repository": resp["repositoryName"]}

def cleanup_resources(ecr_client, repo_name):
    try:
        ecr_client.delete_lifecycle_policy(repositoryName=repo_name)
        return {"status": "deleted_policy", "repository": repo_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("LifecyclePolicyNotFoundException", "RepositoryNotFoundException"):
            return {"status": "already_absent"}
        raise

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    ecr = boto3.client("ecr", region_name=REGION)
    verify_account_lock(sts)
    return apply_ecr_lifecycle_policy(ecr, ECR_REPO_NAME)

if __name__ == "__main__":
    print(json.dumps(run_guard(), indent=2))
