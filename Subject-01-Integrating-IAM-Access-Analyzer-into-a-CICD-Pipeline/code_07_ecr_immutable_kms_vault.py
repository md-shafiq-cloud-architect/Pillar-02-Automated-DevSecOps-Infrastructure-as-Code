# Topic: Code 07 Ecr Immutable Kms Vault
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
import json
import boto3
from botocore.exceptions import ClientError
# Linked Notes: Pillar-02 Subject-01 -> Notes [2, 6, 10, 22]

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
