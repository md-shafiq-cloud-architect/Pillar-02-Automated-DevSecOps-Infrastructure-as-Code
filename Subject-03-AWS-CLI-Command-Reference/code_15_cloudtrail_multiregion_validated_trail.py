# Topic: CloudTrail Multi-Region Encrypted Trail & Log Integrity Validation
# Keywords/Synonyms: cloudtrail, create-trail, start-logging, stop-logging, delete-trail, kms
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [8]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudTrailImmutableAuditTrailControl",
            "Effect": "Allow",
            "Action": [
                "cloudtrail:CreateTrail",
                "cloudtrail:StartLogging",
                "cloudtrail:StopLogging",
                "cloudtrail:DeleteTrail",
            ],
            "Resource": f"arn:aws:cloudtrail:*:{EXPECTED_ACCOUNT_ID}:trail/*",
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account


def deploy_hardened_cloudtrail(ct_client, trail_name, s3_bucket, kms_key_arn, sns_topic=None):
    if not s3_bucket:
        raise ValueError("Target S3 bucket name is required for CloudTrail")
    if not kms_key_arn or not kms_key_arn.startswith("arn:aws:kms:"):
        raise ValueError("Customer-managed KMS Key ARN is mandatory for CloudTrail encryption")
    kwargs = {
        "Name": trail_name,
        "S3BucketName": s3_bucket,
        "IsMultiRegionTrail": True,
        "EnableLogFileValidation": True,
        "KmsKeyId": kms_key_arn,
        "TagsList": [{"Key": "AuditTier", "Value": "TamperProof"}],
    }
    if sns_topic:
        kwargs["SnsTopicName"] = sns_topic
    try:
        trail_resp = ct_client.create_trail(**kwargs)
        ct_client.start_logging(Name=trail_resp["TrailARN"])
        return {"TrailARN": trail_resp["TrailARN"], "LogValidation": True, "Logging": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"CloudTrail deployment failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(ct_client, trail_name):
    try:
        ct_client.stop_logging(Name=trail_name)
    except ClientError:
        pass
    try:
        ct_client.delete_trail(Name=trail_name)
    except ClientError:
        pass
    return {"status": "DELETED_TRAIL", "TrailName": trail_name}
