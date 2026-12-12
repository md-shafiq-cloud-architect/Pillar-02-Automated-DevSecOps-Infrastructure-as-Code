# Topic: CloudFormation Stack Termination Protection Enforcer
# Keywords/Synonyms: cloudformation, update-termination-protection, delete-protection, root-stack
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [29]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceStackTerminationProtection",
            "Effect": "Allow",
            "Action": [
                "cloudformation:UpdateTerminationProtection",
                "cloudformation:DescribeStacks",
            ],
            "Resource": f"arn:aws:cloudformation:*:{EXPECTED_ACCOUNT_ID}:stack/*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account

def enable_stack_termination_lock(cfn_client, stack_name, is_nested_child=False):
    if is_nested_child:
        raise ValueError("Termination protection must be applied on the Root Stack, not child nested stacks")
    if not stack_name:
        raise ValueError("Valid stack_name is required")
    try:
        resp = cfn_client.update_termination_protection(
            EnableTerminationProtection=True,
            StackName=stack_name,
        )
        return {"StackId": resp["StackId"], "EnableTerminationProtection": True}
    except ClientError as exc:
        raise RuntimeError(f"Termination protection failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(cfn_client, stack_name):
    try:
        cfn_client.update_termination_protection(
            EnableTerminationProtection=False,
            StackName=stack_name,
        )
    except ClientError:
        pass
    return {"status": "TERMINATION_PROTECTION_DISABLED", "StackName": stack_name}
