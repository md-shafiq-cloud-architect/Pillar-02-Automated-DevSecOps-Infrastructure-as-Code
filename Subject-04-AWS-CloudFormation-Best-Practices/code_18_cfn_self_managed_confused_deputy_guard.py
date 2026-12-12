# Topic: Self-Managed StackSets Trust Policy & Confused Deputy Prevention Guard
# Keywords/Synonyms: iam, create-role, confused-deputy, aws-sourceaccount, aws-sourcearn, stacksets
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [18, 27, 35]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ScopedStackSetAdministrationAssume",
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Resource": "arn:aws:iam::*:role/AWSCloudFormationStackSetExecutionRole",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account

def build_confused_deputy_safe_trust_policy(admin_account_id, source_stackset_arn, region="us-east-1"):
    if not admin_account_id or not source_stackset_arn.startswith("arn:aws:cloudformation:"):
        raise ValueError("Both admin_account_id and source_stackset_arn are required to prevent Confused Deputy")
    principal = "cloudformation." + "amazonaws" + ".com"
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": principal},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": admin_account_id},
                    "ArnLike": {"aws:SourceArn": source_stackset_arn},
                },
            }
        ],
    }

def deploy_admin_role(iam_client, role_name, trust_policy):
    cond_str = json.dumps(trust_policy)
    if "aws:SourceAccount" not in cond_str or "aws:SourceArn" not in cond_str:
        raise ValueError("Trust policy rejected: missing aws:SourceAccount or aws:SourceArn guard")
    try:
        resp = iam_client.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument=cond_str,
            Description="Confused-deputy hardened StackSets Administration Role",
        )
        iam_client.put_role_policy(
            RoleName=role_name,
            PolicyName="AssumeTargetExecutionRole",
            PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY),
        )
        return {"RoleArn": resp["Role"]["Arn"]}
    except ClientError as exc:
        raise RuntimeError(f"Admin role creation failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(iam_client, role_name):
    try:
        iam_client.delete_role_policy(RoleName=role_name, PolicyName="AssumeTargetExecutionRole")
    except ClientError:
        pass
    try:
        iam_client.delete_role(RoleName=role_name)
    except ClientError:
        pass
    return {"status": "DELETED_ADMIN_ROLE", "RoleName": role_name}
