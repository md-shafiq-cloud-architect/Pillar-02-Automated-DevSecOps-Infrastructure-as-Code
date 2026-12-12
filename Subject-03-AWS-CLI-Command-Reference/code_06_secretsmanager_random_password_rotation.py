# Topic: Secrets Manager Strong Password Generation & Automated Lambda Rotation
# Keywords/Synonyms: secretsmanager, get-random-password, put-secret-value, rotate-secret, lambda
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [3]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowSecretRotationAndRandomGen",
            "Effect": "Allow",
            "Action": [
                "secretsmanager:GetRandomPassword",
                "secretsmanager:PutSecretValue",
                "secretsmanager:RotateSecret",
                "secretsmanager:CancelRotateSecret",
            ],
            "Resource": f"arn:aws:secretsmanager:us-east-1:{EXPECTED_ACCOUNT_ID}:secret:prod/*",
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account


def rotate_with_strong_password(sm_client, secret_id, lambda_arn, rotation_days=30, length=32):
    if length < 20 or length > 4096:
        raise ValueError("Generated password length must be at least 20 characters")
    if rotation_days < 1 or rotation_days > 1000:
        raise ValueError("Rotation schedule must be between 1 and 1000 days")
    try:
        pwd_resp = sm_client.get_random_password(
            PasswordLength=length,
            ExcludeCharacters="\"'@/\\",
            RequireEachIncludedType=True,
        )
        sm_client.put_secret_value(
            SecretId=secret_id,
            SecretString=json.dumps({"password": pwd_resp["RandomPassword"]}),
        )
        rot_resp = sm_client.rotate_secret(
            SecretId=secret_id,
            RotationLambdaARN=lambda_arn,
            RotationRules={"AutomaticallyAfterDays": rotation_days, "Duration": "2h"},
            RotateImmediately=False,
        )
        return {"ARN": rot_resp["ARN"], "VersionId": rot_resp.get("VersionId")}
    except ClientError as exc:
        raise RuntimeError(f"Secret rotation failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(sm_client, secret_id):
    try:
        sm_client.cancel_rotate_secret(SecretId=secret_id)
    except ClientError:
        pass
    return {"status": "ROTATION_CANCELLED", "SecretId": secret_id}
