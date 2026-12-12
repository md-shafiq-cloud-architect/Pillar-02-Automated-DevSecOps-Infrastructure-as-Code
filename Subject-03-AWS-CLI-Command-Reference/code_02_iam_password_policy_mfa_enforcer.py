# Topic: IAM Account Password Policy & Hardware/Virtual MFA Enforcement
# Keywords/Synonyms: iam, update-account-password-policy, enable-mfa-device, create-user, totp
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [1]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowAccountPasswordAndMfaHardening",
            "Effect": "Allow",
            "Action": [
                "iam:UpdateAccountPasswordPolicy",
                "iam:DeleteAccountPasswordPolicy",
                "iam:EnableMFADevice",
                "iam:DeactivateMFADevice",
            ],
            "Resource": "*",
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account


def enforce_password_and_mfa(iam_client, user_name, mfa_serial, code_1, code_2, min_length=14):
    if min_length < 14:
        raise ValueError("Password length below 14 characters violates security baseline")
    if not (len(code_1) == 6 and code_1.isdigit() and len(code_2) == 6 and code_2.isdigit()):
        raise ValueError("MFA TOTP codes must be two consecutive 6-digit tokens")
    if not mfa_serial.startswith("arn:aws:iam::"):
        raise ValueError("Invalid MFA device serial ARN")
    try:
        iam_client.update_account_password_policy(
            MinimumPasswordLength=min_length,
            RequireSymbols=True,
            RequireNumbers=True,
            RequireUppercaseCharacters=True,
            RequireLowercaseCharacters=True,
            AllowUsersToChangePassword=True,
            MaxPasswordAge=90,
            PasswordReusePrevention=24,
            HardExpiry=True,
        )
        iam_client.enable_mfa_device(
            UserName=user_name,
            SerialNumber=mfa_serial,
            AuthenticationCode1=code_1,
            AuthenticationCode2=code_2,
        )
        return {"UserName": user_name, "MfaSerial": mfa_serial, "MinLength": min_length}
    except ClientError as exc:
        raise RuntimeError(f"IAM MFA/Password enforcement failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(iam_client, user_name, mfa_serial):
    try:
        iam_client.deactivate_mfa_device(UserName=user_name, SerialNumber=mfa_serial)
    except ClientError:
        pass
    try:
        iam_client.delete_account_password_policy()
    except ClientError:
        pass
    return {"status": "CLEANED", "user": user_name, "mfa": mfa_serial}
