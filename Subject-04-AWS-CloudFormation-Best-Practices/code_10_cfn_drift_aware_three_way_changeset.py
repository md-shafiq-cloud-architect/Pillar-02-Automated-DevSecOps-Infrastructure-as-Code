# Topic: CloudFormation Three-Way Drift-Aware Change Set (REVERT_DRIFT)
# Keywords/Synonyms: cloudformation, create-change-set, revert-drift, three-way-comparison, drift
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [9, 10]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "DriftAwareChangeSetControl",
            "Effect": "Allow",
            "Action": [
                "cloudformation:CreateChangeSet",
                "cloudformation:DescribeChangeSet",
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

def create_revert_drift_changeset(cfn_client, stack_name, cs_name, template_dict, has_db_replacement=False, snapshot_verified=True):
    if has_db_replacement and not snapshot_verified:
        raise ValueError("Database Replacement detected without verified snapshot backup")
    try:
        cs_resp = cfn_client.create_change_set(
            StackName=stack_name,
            ChangeSetName=cs_name,
            TemplateBody=json.dumps(template_dict),
            DeploymentMode="REVERT_DRIFT",
            Capabilities=["CAPABILITY_NAMED_IAM"],
        )
        desc = cfn_client.describe_change_set(ChangeSetName=cs_resp["Id"])
        drifted = [
            c["ResourceChange"]["LogicalResourceId"]
            for c in desc.get("Changes", [])
            if c.get("ResourceChange", {}).get("ResourceDriftStatus") == "DRIFTED"
        ]
        return {
            "ChangeSetId": cs_resp["Id"],
            "DeploymentMode": "REVERT_DRIFT",
            "DriftedResources": drifted,
        }
    except ClientError as exc:
        raise RuntimeError(f"Drift-aware ChangeSet failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(cfn_client, stack_name, cs_name):
    try:
        cfn_client.delete_change_set(StackName=stack_name, ChangeSetName=cs_name)
    except ClientError:
        pass
    return {"status": "DELETED_DRIFT_CHANGESET", "ChangeSetName": cs_name}
