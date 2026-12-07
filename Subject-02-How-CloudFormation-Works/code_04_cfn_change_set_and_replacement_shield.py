# Topic: CloudFormation Change Set Preview & Database Replacement Shield
# Keywords/Synonyms: change-set, replacement-protection, rds-data-loss, update-stack, pre-deployment
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [1, 108, 109, 110, 111, 113, 115, 116, 117, 119]

import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "cloudformation:CreateChangeSet", "cloudformation:DescribeChangeSet",
                "cloudformation:ExecuteChangeSet", "cloudformation:DeleteChangeSet"
            ],
            "Resource": f"arn:aws:cloudformation:*:{EXPECTED_ACCOUNT_ID}:stack/*"
        }
    ]
}
STATEFUL_TYPES = {"AWS::RDS::DBInstance", "AWS::RDS::DBCluster", "AWS::DynamoDB::Table", "AWS::EC2::Volume"}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Invalid AWS Account Context")
    return True

def preview_and_guard_change_set(stack_name, template_body, allow_replacement=False, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    cs_name = f"cs-guard-{uuid.uuid4().hex[:10]}"
    cfn.create_change_set(
        StackName=stack_name,
        TemplateBody=template_body,
        ChangeSetName=cs_name,
        ChangeSetType="UPDATE"
    )
    waiter = cfn.get_waiter("change_set_create_complete")
    waiter.wait(StackName=stack_name, ChangeSetName=cs_name, WaiterConfig={"Delay": 3, "MaxAttempts": 15})
    desc = cfn.describe_change_set(StackName=stack_name, ChangeSetName=cs_name)
    for change in desc.get("Changes", []):
        rc = change.get("ResourceChange", {})
        if rc.get("ResourceType") in STATEFUL_TYPES and rc.get("Replacement") == "True" and not allow_replacement:
            cfn.delete_change_set(StackName=stack_name, ChangeSetName=cs_name)
            raise RuntimeError(f"DATA_LOSS_BLOCK: Replacement detected on {rc.get('LogicalResourceId')}")
    return {"change_set": cs_name, "changes_count": len(desc.get("Changes", []))}

def cleanup_resources(stack_name, cs_name, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    try:
        cfn.delete_change_set(StackName=stack_name, ChangeSetName=cs_name)
        return {"cleanup": "CHANGE_SET_DELETED", "change_set": cs_name}
    except ClientError:
        return {"cleanup": "NO_ACTIVE_CHANGE_SET"}
