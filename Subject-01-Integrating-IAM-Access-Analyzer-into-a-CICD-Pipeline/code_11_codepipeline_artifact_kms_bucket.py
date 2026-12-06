# Topic: Code 11 Codepipeline Artifact Kms Bucket
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
import json
import boto3
from botocore.exceptions import ClientError
# Linked Notes: Pillar-02 Subject-01 -> Notes [19, 20]

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
BUCKET_NAME = f"cicd-workshop-artifacts-{EXPECTED_ACCOUNT_ID}-{REGION}"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "HardenedArtifactBucketLifecycle",
            "Effect": "Allow",
            "Action": [
                "s3:CreateBucket",
                "s3:HeadBucket",
                "s3:PutBucketPublicAccessBlock",
                "s3:PutEncryptionConfiguration",
                "s3:PutBucketVersioning",
                "s3:DeleteBucket"
            ],
            "Resource": f"arn:aws:s3:::{BUCKET_NAME}"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked account mismatch: {account_id}")
    return account_id

def ensure_hardened_artifact_bucket(s3_client, bucket_name):
    try:
        s3_client.head_bucket(Bucket=bucket_name)
    except ClientError:
        s3_client.create_bucket(Bucket=bucket_name)
    s3_client.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True
        }
    )
    s3_client.put_bucket_versioning(Bucket=bucket_name, VersioningConfiguration={"Status": "Enabled"})
    s3_client.put_bucket_encryption(
        Bucket=bucket_name,
        ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}
    )
    return {"status": "hardened", "bucket": bucket_name}

def cleanup_resources(s3_client, bucket_name):
    paginator = s3_client.get_paginator("list_object_versions")
    for page in paginator.paginate(Bucket=bucket_name):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]} for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if objs:
            s3_client.delete_objects(Bucket=bucket_name, Delete={"Objects": objs})
    s3_client.delete_bucket(Bucket=bucket_name)
    return {"status": "deleted", "bucket": bucket_name}

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    s3 = boto3.client("s3", region_name=REGION)
    verify_account_lock(sts)
    return ensure_hardened_artifact_bucket(s3, BUCKET_NAME)

if __name__ == "__main__":
    print(json.dumps(run_guard(), indent=2))
