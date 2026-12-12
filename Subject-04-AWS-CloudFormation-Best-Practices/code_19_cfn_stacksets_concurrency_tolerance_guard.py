# Topic: CloudFormation StackSets Safe Concurrency & Failure Tolerance Deployment
# Keywords/Synonyms: cloudformation, create-stack-set, update-stack-set, failure-tolerance, concurrency
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [19, 21, 22]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "StackSetsControlledRollout",
            "Effect": "Allow",
            "Action": [
                "cloudformation:CreateStackSet",
                "cloudformation:UpdateStackSet",
                "cloudformation:DeleteStackSet",
            ],
            "Resource": f"arn:aws:cloudformation:*:{EXPECTED_ACCOUNT_ID}:stackset/*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account

def deploy_safe_stackset(cfn_client, stackset_name, template_dict, max_concurrent_pct=20, failure_tolerance_pct=10, call_as="SELF"):
    if max_concurrent_pct < 1 or max_concurrent_pct > 100:
        raise ValueError("MaxConcurrentPercentage must be between 1 and 100")
    if failure_tolerance_pct < 0 or failure_tolerance_pct > 50:
        raise ValueError("FailureTolerancePercentage above 50% violates progressive rollout safety")
    if call_as not in {"SELF", "DELEGATED_ADMIN"}:
        raise ValueError("CallAs must be SELF or DELEGATED_ADMIN")
    try:
        resp = cfn_client.create_stack_set(
            StackSetName=stackset_name,
            Description="Progressive blast-radius controlled StackSet",
            TemplateBody=json.dumps(template_dict),
            PermissionModel="SERVICE_MANAGED",
            AutoDeployment={"Enabled": True, "RetainStacksOnAccountRemoval": True},
            Capabilities=["CAPABILITY_NAMED_IAM"],
            CallAs=call_as,
            Tags=[{"Key": "RolloutGuard", "Value": "StrictProgressive"}],
        )
        cfn_client.update_stack_set(
            StackSetName=stackset_name,
            UsePreviousTemplate=True,
            OperationPreferences={
                "RegionConcurrencyType": "SEQUENTIAL",
                "FailureTolerancePercentage": failure_tolerance_pct,
                "MaxConcurrentPercentage": max_concurrent_pct,
                "ConcurrencyMode": "STRICT_FAILURE_TOLERANCE",
            },
            CallAs=call_as,
        )
        return {"StackSetId": resp["StackSetId"], "ConcurrencyMode": "STRICT_FAILURE_TOLERANCE"}
    except ClientError as exc:
        raise RuntimeError(f"StackSet rollout failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(cfn_client, stackset_name, call_as="SELF"):
    try:
        cfn_client.delete_stack_set(StackSetName=stackset_name, CallAs=call_as)
    except ClientError:
        pass
    return {"status": "DELETED_STACKSET", "StackSetName": stackset_name}
