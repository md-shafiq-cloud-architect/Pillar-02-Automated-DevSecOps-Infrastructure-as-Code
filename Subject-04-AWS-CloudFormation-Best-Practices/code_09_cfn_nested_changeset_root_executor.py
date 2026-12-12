# Topic: CloudFormation Nested Stack Change Set Root-Only Preview & Execution
# Keywords/Synonyms: cloudformation, create-change-set, include-nested-stacks, execute-change-set
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [8, 13]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "RootNestedChangeSetLifecycle",
            "Effect": "Allow",
            "Action": [
                "cloudformation:CreateChangeSet",
                "cloudformation:DescribeChangeSet",
                "cloudformation:ExecuteChangeSet",
                "cloudformation:DeleteChangeSet",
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

def preview_and_execute_nested_changeset(cfn_client, root_stack_name, cs_name, template_dict, is_root_stack=True, execute=False):
    if not is_root_stack:
        raise ValueError("Child nested stack ChangeSets cannot be executed directly; target Root Stack only")
    try:
        cs_resp = cfn_client.create_change_set(
            StackName=root_stack_name,
            ChangeSetName=cs_name,
            TemplateBody=json.dumps(template_dict),
            IncludeNestedStacks=True,
            Capabilities=["CAPABILITY_NAMED_IAM", "CAPABILITY_AUTO_EXPAND"],
        )
        desc = cfn_client.describe_change_set(ChangeSetName=cs_resp["Id"])
        if desc.get("ExecutionStatus") == "UNAVAILABLE":
            raise ValueError(f"ChangeSet unavailable: {desc.get('StatusReason', 'Not executable from root')}")
        if execute:
            cfn_client.execute_change_set(ChangeSetName=cs_resp["Id"])
        return {
            "RootChangeSetId": cs_resp["Id"],
            "ExecutionStatus": desc.get("ExecutionStatus", "AVAILABLE"),
            "Executed": execute,
        }
    except ClientError as exc:
        raise RuntimeError(f"Nested ChangeSet operation failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(cfn_client, root_stack_name, cs_name):
    try:
        cfn_client.delete_change_set(StackName=root_stack_name, ChangeSetName=cs_name)
    except ClientError:
        pass
    return {"status": "DELETED_ROOT_CHANGESET", "ChangeSetName": cs_name}
