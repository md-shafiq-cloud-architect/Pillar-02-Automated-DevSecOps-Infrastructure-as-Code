# Topic: CloudFormation StackSets Parameter Overrides & RetainStacks Instance Removal
# Keywords/Synonyms: cloudformation, update-stack-instances, delete-stack-instances, parameter-overrides, retain-stacks
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [22, 23, 24, 25]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "StackInstancesOverrideAndSafeDetach",
            "Effect": "Allow",
            "Action": [
                "cloudformation:UpdateStackInstances",
                "cloudformation:DeleteStackInstances",
                "cloudformation:DescribeStackSetOperation",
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

def apply_instance_overrides_and_safe_detach(cfn_client, stackset_name, ou_ids, regions, overrides, filter_type="NONE", call_as="SELF"):
    if filter_type not in {"NONE", "INTERSECTION", "DIFFERENCE", "UNION"}:
        raise ValueError("Invalid AccountFilterType for StackSets deployment targets")
    if not ou_ids or not regions:
        raise ValueError("OrganizationalUnitIds and Regions are required")
    targets = {"OrganizationalUnitIds": ou_ids, "AccountFilterType": filter_type}
    try:
        upd_resp = cfn_client.update_stack_instances(
            StackSetName=stackset_name,
            DeploymentTargets=targets,
            Regions=regions,
            ParameterOverrides=overrides,
            CallAs=call_as,
        )
        return {"OperationId": upd_resp["OperationId"], "FilterType": filter_type}
    except ClientError as exc:
        raise RuntimeError(f"StackSet instance override failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(cfn_client, stackset_name, ou_ids, regions, retain_stacks=True, call_as="SELF"):
    try:
        resp = cfn_client.delete_stack_instances(
            StackSetName=stackset_name,
            DeploymentTargets={"OrganizationalUnitIds": ou_ids},
            Regions=regions,
            RetainStacks=retain_stacks,
            CallAs=call_as,
        )
        return {"status": "DETACHED_INSTANCES", "RetainStacks": retain_stacks, "OperationId": resp.get("OperationId")}
    except ClientError:
        return {"status": "CLEANUP_SKIPPED", "StackSetName": stackset_name}
