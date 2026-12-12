# Topic: KMS Symmetric Master Key Creation & Lockout-Safe Key Policy
# Keywords/Synonyms: kms, create-key, put-key-policy, schedule-key-deletion, cmk
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [2]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnableRootKeyAdministration",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:root"},
            "Action": "kms:*",
            "Resource": "*",
        },
        {
            "Sid": "AllowScopedCryptographicUse",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:role/devsecops/AppCryptoRole"},
            "Action": ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"],
            "Resource": "*",
        },
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account


def create_hardened_kms_key(kms_client, key_policy=None):
    policy_doc = key_policy or LEAST_PRIVILEGE_POLICY
    serialized = json.dumps(policy_doc)
    if "kms:PutKeyPolicy" not in serialized and "kms:*" not in serialized:
        raise ValueError("Key policy lacks PutKeyPolicy admin control; lockout prevented")
    try:
        key_resp = kms_client.create_key(
            Description="DevSecOps Symmetric Master Key",
            KeyUsage="ENCRYPT_DECRYPT",
            KeySpec="SYMMETRIC_DEFAULT",
            Origin="AWS_KMS",
            Policy=serialized,
            Tags=[{"TagKey": "SecurityTier", "TagValue": "Critical"}],
        )
        key_id = key_resp["KeyMetadata"]["KeyId"]
        kms_client.put_key_policy(
            KeyId=key_id,
            PolicyName="default",
            Policy=serialized,
        )
        return {"KeyId": key_id, "Arn": key_resp["KeyMetadata"]["Arn"]}
    except ClientError as exc:
        raise RuntimeError(f"KMS key creation failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(kms_client, key_id, pending_days=7):
    if pending_days < 7 or pending_days > 30:
        pending_days = 7
    try:
        resp = kms_client.schedule_key_deletion(
            KeyId=key_id,
            PendingWindowInDays=pending_days,
        )
        return {"status": "SCHEDULED_DELETION", "KeyId": key_id, "State": resp.get("KeyState")}
    except ClientError:
        return {"status": "CLEANED_OR_ABSENT", "KeyId": key_id}
