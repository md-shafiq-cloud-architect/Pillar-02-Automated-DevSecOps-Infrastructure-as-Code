# Topic: CloudFormation Fail-Safe Stack Policy Enforcer (NotResource Anti-Pattern Blocker)
# Keywords/Synonyms: cloudformation, set-stack-policy, get-stack-policy, stack-policy, rds
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [30]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageFailSafeStackPolicies",
            "Effect": "Allow",
            "Action": ["cloudformation:SetStackPolicy", "cloudformation:GetStackPolicy"],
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

def apply_fail_safe_stack_policy(cfn_client, stack_name, protected_logical_ids, custom_policy=None):
    if not protected_logical_ids and not custom_policy:
        raise ValueError("Provide protected logical resource IDs or a valid Stack Policy document")
    policy_doc = custom_policy or {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "Update:*",
                "Principal": "*",
                "Resource": "*",
            },
            {
                "Effect": "Deny",
                "Action": ["Update:Replace", "Update:Delete"],
                "Principal": "*",
                "Resource": [f"LogicalResourceId/{lid}" for lid in protected_logical_ids],
            },
        ]
    }
    for stmt in policy_doc.get("Statement", []):
        if stmt.get("Effect") == "Allow" and "NotResource" in stmt:
            raise ValueError("NotResource inside Allow statement fails to protect resources; use explicit Deny")
    try:
        cfn_client.set_stack_policy(
            StackName=stack_name,
            StackPolicyBody=json.dumps(policy_doc),
        )
        return {"StackName": stack_name, "ProtectedIds": protected_logical_ids, "Status": "POLICY_APPLIED"}
    except ClientError as exc:
        raise RuntimeError(f"SetStackPolicy failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(cfn_client, stack_name):
    open_policy = {"Statement": [{"Effect": "Allow", "Action": "Update:*", "Principal": "*", "Resource": "*"}]}
    try:
        cfn_client.set_stack_policy(StackName=stack_name, StackPolicyBody=json.dumps(open_policy))
    except ClientError:
        pass
    return {"status": "RESET_STACK_POLICY_ALLOW_ALL", "StackName": stack_name}
