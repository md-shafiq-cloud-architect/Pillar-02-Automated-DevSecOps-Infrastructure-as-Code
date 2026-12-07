# Topic: CloudFormation Stack Refactoring & Modular Nested Stacks Guard
# Keywords/Synonyms: stack-refactoring, create-stack-refactor, nested-stacks, aws-cloudformation-stack
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 7, 145, 146, 147, 148, 149]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "cloudformation:CreateStackRefactor",
                "cloudformation:DescribeStackRefactor",
                "cloudformation:ExecuteStackRefactor"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account verification failed")
    return True

def validate_nested_stack_definitions(template_dict):
    for lid, res in template_dict.get("Resources", {}).items():
        if res.get("Type") == "AWS::CloudFormation::Stack":
            t_url = res.get("Properties", {}).get("TemplateURL", "")
            if not str(t_url).startswith("https://"):
                raise ValueError(f"NESTED_GUARD: {lid} TemplateURL must use secure HTTPS S3 endpoint.")
    return True

def initiate_stack_refactor(stack_definitions, resource_mappings, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    if not resource_mappings:
        raise ValueError("REFACTOR_GUARD: At least one Source-to-Destination ResourceMapping is required.")
    resp = cfn.create_stack_refactor(
        Description="Zero-downtime stack boundary refactoring",
        EnableStackCreation=True,
        ResourceMappings=resource_mappings,
        StackDefinitions=stack_definitions
    )
    return {"refactor_id": resp["StackRefactorId"], "mappings": len(resource_mappings)}

def cleanup_resources(refactor_id, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    try:
        desc = cfn.describe_stack_refactor(StackRefactorId=refactor_id)
        return {"cleanup": "REFACTOR_AUDITED", "status": desc.get("Status")}
    except ClientError:
        return {"cleanup": "REFACTOR_NOT_FOUND"}
