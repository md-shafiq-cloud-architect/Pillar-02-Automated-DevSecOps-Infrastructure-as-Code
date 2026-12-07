# Topic: CloudFormation Termination Protection & Stack Policy Enforcement
# Keywords/Synonyms: termination-protection, stack-policy, update-protection, accidental-deletion
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 120, 121, 122, 123, 124, 125]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "cloudformation:UpdateTerminationProtection",
                "cloudformation:SetStackPolicy",
                "cloudformation:GetStackPolicy"
            ],
            "Resource": f"arn:aws:cloudformation:*:{EXPECTED_ACCOUNT_ID}:stack/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account ID mismatch")
    return True

def enforce_stack_protection(stack_name, protected_logical_ids, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    cfn.update_termination_protection(EnableTerminationProtection=True, StackName=stack_name)
    policy_doc = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "Update:*",
                "Principal": "*",
                "Resource": "*"
            },
            {
                "Effect": "Deny",
                "Action": ["Update:Replace", "Update:Delete"],
                "Principal": "*",
                "Resource": [f"LogicalResourceId/{lid}" for lid in protected_logical_ids]
            }
        ]
    }
    cfn.set_stack_policy(StackName=stack_name, StackPolicyBody=json.dumps(policy_doc))
    return {"stack": stack_name, "termination_protection": True, "protected_resources": protected_logical_ids}

def cleanup_resources(stack_name, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    try:
        cfn.update_termination_protection(EnableTerminationProtection=False, StackName=stack_name)
        allow_all = {"Statement": [{"Effect": "Allow", "Action": "Update:*", "Principal": "*", "Resource": "*"}]}
        cfn.set_stack_policy(StackName=stack_name, StackPolicyBody=json.dumps(allow_all))
        return {"cleanup": "PROTECTION_RELEASED", "stack": stack_name}
    except ClientError as exc:
        if "does not exist" in exc.response["Error"]["Message"]:
            return {"cleanup": "ALREADY_CLEAN"}
        raise
