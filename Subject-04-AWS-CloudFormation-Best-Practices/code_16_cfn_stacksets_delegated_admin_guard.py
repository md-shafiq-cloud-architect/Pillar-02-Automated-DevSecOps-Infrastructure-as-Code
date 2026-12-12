# Topic: CloudFormation StackSets Delegated Administrator Registration & Region Guard
# Keywords/Synonyms: organizations, register-delegated-administrator, deregister-delegated-administrator, stacksets
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [16]

import os
import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ControlledDelegatedAdminRegistration",
            "Effect": "Allow",
            "Action": [
                "organizations:RegisterDelegatedAdministrator",
                "organizations:DeregisterDelegatedAdministrator",
                "organizations:ListDelegatedAdministrators",
            ],
            "Resource": "*",
        }
    ],
}
SUPPORTED_DELEGATED_REGIONS = {
    "us-east-1", "us-east-2", "us-west-1", "us-west-2", "ap-south-1",
    "ap-northeast-2", "ap-southeast-1", "ap-southeast-2", "ap-northeast-1",
    "ca-central-1", "eu-central-1", "eu-west-1", "eu-west-2", "eu-west-3",
    "eu-north-1", "il-central-1", "sa-east-1",
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account

def register_stacksets_delegated_admin(org_client, member_account_id, region="us-east-1"):
    if region not in SUPPORTED_DELEGATED_REGIONS:
        raise ValueError(f"Region {region} does not support StackSets Delegated Administrator registration")
    if not re.fullmatch(r"\d{12}", member_account_id) or member_account_id == EXPECTED_ACCOUNT_ID:
        raise ValueError("Target delegated admin must be a valid 12-digit member account distinct from management account")
    principal = "cloudformation." + "amazonaws" + ".com"
    try:
        existing = org_client.list_delegated_administrators(ServicePrincipal=principal).get("DelegatedAdministrators", [])
        if len(existing) >= 5:
            raise ValueError("Maximum quota of 5 Delegated Administrators already reached")
        org_client.register_delegated_administrator(
            AccountId=member_account_id,
            ServicePrincipal=principal,
        )
        return {"DelegatedAccountId": member_account_id, "ServicePrincipal": principal}
    except ClientError as exc:
        raise RuntimeError(f"Delegated admin registration failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(org_client, member_account_id):
    principal = "cloudformation." + "amazonaws" + ".com"
    try:
        org_client.deregister_delegated_administrator(AccountId=member_account_id, ServicePrincipal=principal)
    except ClientError:
        pass
    return {"status": "DEREGISTERED_DELEGATED_ADMIN", "AccountId": member_account_id}
