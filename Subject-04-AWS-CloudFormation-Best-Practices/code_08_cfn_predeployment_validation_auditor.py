# Topic: CloudFormation Pre-Deployment Validation & Event Error Auditor
# Keywords/Synonyms: cloudformation, create-change-set, describe-events, pre-deployment-validation
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [14]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PreDeploymentValidationAndEventAudit",
            "Effect": "Allow",
            "Action": [
                "cloudformation:CreateChangeSet",
                "cloudformation:DeleteChangeSet",
                "cloudformation:DescribeEvents",
                "s3:ListBucket",
                "ec2:DescribeSecurityGroups",
            ],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account

def run_predeployment_changeset_check(cfn_client, stack_name, change_set_name, template_dict, disable_validation=False):
    if disable_validation:
        raise ValueError("Disabling Pre-Deployment Validation is forbidden by security policy")
    if not stack_name or not change_set_name:
        raise ValueError("StackName and ChangeSetName are required")
    try:
        cs_resp = cfn_client.create_change_set(
            StackName=stack_name,
            ChangeSetName=change_set_name,
            TemplateBody=json.dumps(template_dict),
            ChangeSetType="UPDATE",
            Capabilities=["CAPABILITY_NAMED_IAM"],
        )
        ev_resp = cfn_client.describe_events(ChangeSetName=cs_resp["Id"])
        val_errors = [
            e.get("ValidationStatusReason", "UNKNOWN")
            for e in ev_resp.get("OperationEvents", [])
            if e.get("EventType") == "VALIDATION_ERROR"
        ]
        if val_errors:
            raise ValueError(f"Pre-deployment validation failed: {val_errors}")
        return {"ChangeSetId": cs_resp["Id"], "ValidationErrors": 0}
    except ClientError as exc:
        raise RuntimeError(f"Pre-deployment check error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(cfn_client, stack_name, change_set_name):
    try:
        cfn_client.delete_change_set(StackName=stack_name, ChangeSetName=change_set_name)
    except ClientError:
        pass
    return {"status": "DELETED_CHANGESET", "ChangeSetName": change_set_name}
