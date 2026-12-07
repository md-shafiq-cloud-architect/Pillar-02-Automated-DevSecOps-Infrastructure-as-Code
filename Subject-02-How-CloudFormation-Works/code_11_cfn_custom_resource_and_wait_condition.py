# Topic: CloudFormation Custom Resource & WaitCondition Signal Guard
# Keywords/Synonyms: custom-resource, wait-condition, presigned-url, lambda-backed, signal-validation
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 154, 155, 156, 157, 158, 159]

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
            "Action": ["cloudformation:SignalResource", "lambda:InvokeFunction"],
            "Resource": f"arn:aws:*:{EXPECTED_ACCOUNT_ID}:*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account mismatch detected")
    return True

def validate_custom_and_wait_resources(template_dict):
    resources = template_dict.get("Resources", {})
    for lid, res in resources.items():
        r_type = res.get("Type", "")
        props = res.get("Properties", {})
        if r_type.startswith("Custom::") or r_type == "AWS::CloudFormation::CustomResource":
            if "ServiceToken" not in props:
                raise ValueError(f"CUSTOM_GUARD: {lid} missing mandatory ServiceToken.")
        if r_type == "AWS::CloudFormation::WaitCondition":
            timeout = int(props.get("Timeout", 0))
            if timeout <= 0 or timeout > 43200:
                raise ValueError(f"WAIT_GUARD: {lid} Timeout must be 1 to 43200 seconds.")
            if "Handle" not in props:
                raise ValueError(f"WAIT_GUARD: {lid} missing WaitConditionHandle reference.")
    return True

def send_cfn_signal(stack_name, logical_id, unique_id, status="SUCCESS", cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if status not in {"SUCCESS", "FAILURE"}:
        raise ValueError("SIGNAL_GUARD: Status must be SUCCESS or FAILURE.")
    cfn = cfn_client or boto3.client("cloudformation")
    cfn.signal_resource(StackName=stack_name, LogicalResourceId=logical_id, UniqueId=unique_id, Status=status)
    return {"signal": status, "logical_id": logical_id, "unique_id": unique_id}

def cleanup_resources(stack_name, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    try:
        cfn.delete_stack(StackName=stack_name)
        return {"cleanup": "CUSTOM_STACK_DELETED", "stack": stack_name}
    except ClientError:
        return {"cleanup": "ALREADY_CLEAN"}
