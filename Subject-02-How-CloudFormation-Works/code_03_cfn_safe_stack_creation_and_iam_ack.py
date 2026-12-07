# Topic: CloudFormation Safe Stack Creation & IAM Capability Gate
# Keywords/Synonyms: create-stack, capability-named-iam, cross-stack-export, waiters, idempotency
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [3, 11, 38, 41, 106, 207]

import os
import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["cloudformation:CreateStack", "cloudformation:DescribeStacks", "cloudformation:DeleteStack"],
            "Resource": f"arn:aws:cloudformation:*:{EXPECTED_ACCOUNT_ID}:stack/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized account {account_id}")
    return True

def deploy_verified_stack(stack_name, template_body, params=None, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    parsed = json.loads(template_body)
    has_iam = any(r.get("Type", "").startswith("AWS::IAM::") for r in parsed.get("Resources", {}).values())
    capabilities = ["CAPABILITY_NAMED_IAM"] if has_iam else []
    try:
        existing = cfn.describe_stacks(StackName=stack_name)["Stacks"]
        if existing:
            return {"status": "IDEMPOTENT_EXISTS", "stack_id": existing[0]["StackId"]}
    except ClientError as exc:
        if "does not exist" not in exc.response["Error"]["Message"]:
            raise
    resp = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=template_body,
        Parameters=params or [],
        Capabilities=capabilities,
        OnFailure="ROLLBACK",
        ClientRequestToken=f"req-{uuid.uuid4().hex[:16]}"
    )
    waiter = cfn.get_waiter("stack_create_complete")
    waiter.wait(StackName=stack_name, WaiterConfig={"Delay": 5, "MaxAttempts": 20})
    return {"status": "CREATE_COMPLETE", "stack_id": resp["StackId"], "capabilities": capabilities}

def cleanup_resources(stack_name, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    try:
        cfn.delete_stack(StackName=stack_name)
        waiter = cfn.get_waiter("stack_delete_complete")
        waiter.wait(StackName=stack_name, WaiterConfig={"Delay": 5, "MaxAttempts": 20})
        return {"cleanup": "DELETE_COMPLETE", "stack": stack_name}
    except ClientError as exc:
        if "does not exist" in exc.response["Error"]["Message"]:
            return {"cleanup": "ALREADY_CLEAN"}
        raise
