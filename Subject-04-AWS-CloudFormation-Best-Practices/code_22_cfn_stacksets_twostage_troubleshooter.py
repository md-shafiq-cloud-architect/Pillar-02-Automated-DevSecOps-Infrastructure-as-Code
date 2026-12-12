# Topic: StackSets Two-Stage RoleProvisioning & INOPERABLE Instance Troubleshooter
# Keywords/Synonyms: cloudformation, describe-stack-set-operation, list-stack-instances, inoperable, role-provisioning
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [19, 28]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "StackSetsTwoStageOperationAudit",
            "Effect": "Allow",
            "Action": [
                "cloudformation:DescribeStackSetOperation",
                "cloudformation:ListStackSetOperationResults",
                "cloudformation:ListStackInstances",
                "cloudformation:StopStackSetOperation",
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

def audit_stackset_operation_health(cfn_client, stackset_name, operation_id, call_as="SELF"):
    if not stackset_name or not operation_id:
        raise ValueError("StackSetName and OperationId are required")
    try:
        op = cfn_client.describe_stack_set_operation(
            StackSetName=stackset_name,
            OperationId=operation_id,
            CallAs=call_as,
        )["StackSetOperation"]
        failed_count = op.get("FailedStackInstancesCount", 0)
        failed_inst = cfn_client.list_stack_instances(
            StackSetName=stackset_name,
            Filters=[{"Name": "DETAILED_STATUS", "Values": ["FAILED"]}],
            CallAs=call_as,
        ).get("Summaries", [])
        inoperable = [s["Account"] for s in failed_inst if s.get("Status") == "INOPERABLE"]
        if failed_count > 0 or inoperable:
            raise ValueError(f"Silent StackSet failure detected: failed={failed_count}, inoperable={inoperable}")
        return {"OperationStatus": op.get("Status"), "FailedCount": 0, "Healthy": True}
    except ClientError as exc:
        raise RuntimeError(f"Operation audit failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(cfn_client, stackset_name, operation_id, call_as="SELF"):
    try:
        cfn_client.stop_stack_set_operation(StackSetName=stackset_name, OperationId=operation_id, CallAs=call_as)
    except ClientError:
        pass
    return {"status": "STOPPED_OPERATION_IF_RUNNING", "OperationId": operation_id}
