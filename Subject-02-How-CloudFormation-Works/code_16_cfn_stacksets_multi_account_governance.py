# Topic: CloudFormation StackSets Multi-Account & Multi-Region Governance
# Keywords/Synonyms: stacksets, service-managed, self-managed, concurrency-mode, organizational-units
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88]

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
                "cloudformation:CreateStackSet",
                "cloudformation:CreateStackInstances",
                "cloudformation:DescribeStackSet",
                "cloudformation:DeleteStackSet"
            ],
            "Resource": f"arn:aws:cloudformation:*:{EXPECTED_ACCOUNT_ID}:stackset/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue Account ID")
    return True

def deploy_governed_stackset(stackset_name, template_body, ou_ids, regions, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    if not ou_ids or not regions:
        raise ValueError("STACKSET_GUARD: Both OrganizationalUnitIds and Regions are mandatory.")
    ss_resp = cfn.create_stack_set(
        StackSetName=stackset_name,
        TemplateBody=template_body,
        PermissionModel="SERVICE_MANAGED",
        AutoDeployment={"Enabled": True, "RetainStacksOnAccountRemoval": False},
        ManagedExecution={"Active": True}
    )
    op_resp = cfn.create_stack_instances(
        StackSetName=stackset_name,
        DeploymentTargets={"OrganizationalUnitIds": ou_ids},
        Regions=regions,
        OperationPreferences={
            "RegionConcurrencyType": "PARALLEL",
            "MaxConcurrentPercentage": 25,
            "FailureTolerancePercentage": 10,
            "ConcurrencyMode": "SOFT_FAILURE_TOLERANCE"
        }
    )
    return {"stackset_id": ss_resp["StackSetId"], "operation_id": op_resp["OperationId"]}

def cleanup_resources(stackset_name, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    try:
        cfn.delete_stack_set(StackSetName=stackset_name)
        return {"cleanup": "STACKSET_DELETED", "stackset": stackset_name}
    except ClientError:
        return {"cleanup": "STACKSET_ALREADY_CLEAN"}
