import json
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
REPO_NAME = "cicd-workshop"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CodeCommitRepoLifecycle",
            "Effect": "Allow",
            "Action": [
                "codecommit:CreateRepository",
                "codecommit:GetRepository",
                "codecommit:DeleteRepository"
            ],
            "Resource": f"arn:aws:codecommit:{REGION}:{EXPECTED_ACCOUNT_ID}:{REPO_NAME}"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked unauthorized account: {account_id}")
    return account_id

def ensure_codecommit_repo(cc_client, repo_name):
    try:
        existing = cc_client.get_repository(repositoryName=repo_name)
        meta = existing["repositoryMetadata"]
        return {"status": "exists", "repo_id": meta["repositoryId"], "arn": meta["Arn"]}
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
            raise
    created = cc_client.create_repository(
        repositoryName=repo_name,
        repositoryDescription="DevSecOps CI/CD Protected Source Vault"
    )
    meta = created["repositoryMetadata"]
    return {"status": "created", "repo_id": meta["repositoryId"], "arn": meta["Arn"]}

def cleanup_resources(cc_client, repo_name):
    try:
        resp = cc_client.delete_repository(repositoryName=repo_name)
        return {"status": "deleted", "repositoryId": resp.get("repositoryId")}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "RepositoryDoesNotExistException":
            return {"status": "already_absent"}
        raise

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    cc = boto3.client("codecommit", region_name=REGION)
    verify_account_lock(sts)
    return ensure_codecommit_repo(cc, REPO_NAME)

if __name__ == "__main__":
    print(json.dumps(run_guard(), indent=2))
