# Topic: CloudFormation IaC Generator Scan & Zero-Downtime Resource Import
# Keywords/Synonyms: iac-generator, start-resource-scan, resource-import, deletion-policy-retain
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 24, 138, 139, 140, 141, 142, 143, 144]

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
            "Action": [
                "cloudformation:StartResourceScan",
                "cloudformation:DescribeResourceScan",
                "cloudformation:CreateChangeSet"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account lock validation failed")
    return True

def validate_import_template_and_start_scan(template_dict, resources_to_import, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    for item in resources_to_import:
        lid = item["LogicalResourceId"]
        res_def = template_dict.get("Resources", {}).get(lid, {})
        if res_def.get("DeletionPolicy") != "Retain":
            raise ValueError(f"IMPORT_GUARD: {lid} must explicitly declare DeletionPolicy: Retain.")
    scan_resp = cfn.start_resource_scan()
    return {"scan_id": scan_resp["ResourceScanId"], "validated_imports": len(resources_to_import)}

def create_import_change_set(stack_name, template_body, resources_to_import, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    validate_import_template_and_start_scan(json.loads(template_body), resources_to_import, cfn, sts_client)
    cs_name = f"import-cs-{uuid.uuid4().hex[:10]}"
    cfn.create_change_set(
        StackName=stack_name,
        TemplateBody=template_body,
        ChangeSetName=cs_name,
        ChangeSetType="IMPORT",
        ResourcesToImport=resources_to_import
    )
    return {"change_set": cs_name, "type": "IMPORT"}

def cleanup_resources(stack_name, cs_name, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    try:
        cfn.delete_change_set(StackName=stack_name, ChangeSetName=cs_name)
        return {"cleanup": "IMPORT_CS_DELETED", "change_set": cs_name}
    except ClientError:
        return {"cleanup": "ALREADY_CLEAN"}
