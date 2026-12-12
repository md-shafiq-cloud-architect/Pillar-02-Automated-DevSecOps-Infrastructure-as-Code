# Topic: CloudFormation CloudTrail Audit Trail & Tag/URL Credential Hygiene Guard
# Keywords/Synonyms: cloudtrail, create-trail, noecho, tag-hygiene, credential-leak, fips
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [31, 37, 39]

import os
import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudFormationCloudTrailAuditControl",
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

def scan_template_hygiene_and_enable_trail(ct_client, trail_name, s3_bucket, tags_list, template_urls=None):
    for tag in tags_list:
        val = str(tag.get("Value", ""))
        if re.search(r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|AKIA[0-9A-Z]{16})", val):
            raise ValueError("PII email or AWS Access Key detected inside Stack Tags (leaks to billing/logs)")
    for u in (template_urls or []):
        if "@" in u or "X-Amz-Security-Token" in u:
            raise ValueError("Embedded credentials detected inside TemplateURL")
    try:
        t_resp = ct_client.create_trail(
            Name=trail_name,
            S3BucketName=s3_bucket,
            IsMultiRegionTrail=True,
            EnableLogFileValidation=True,
        )
        ct_client.start_logging(Name=t_resp["TrailARN"])
        return {"TrailARN": t_resp["TrailARN"], "HygienePassed": True}
    except ClientError as exc:
        raise RuntimeError(f"CloudTrail audit setup failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ct_client, trail_name):
    try:
        ct_client.stop_logging(Name=trail_name)
    except ClientError:
        pass
    try:
        ct_client.delete_trail(Name=trail_name)
    except ClientError:
        pass
    return {"status": "DELETED_CFN_AUDIT_TRAIL", "TrailName": trail_name}
