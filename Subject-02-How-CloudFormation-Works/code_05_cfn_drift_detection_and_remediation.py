# Topic: CloudFormation Drift Detection & Drift-Aware Change Set Guard
# Keywords/Synonyms: drift-detection, detect-stack-drift, revert-drift, unmanaged-changes, compliance
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 114, 134, 135, 136, 137]

import os
import time
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "cloudformation:DetectStackDrift",
                "cloudformation:DescribeStackDriftDetectionStatus",
                "cloudformation:DescribeStackResourceDrifts"
            ],
            "Resource": f"arn:aws:cloudformation:*:{EXPECTED_ACCOUNT_ID}:stack/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account verification failed")
    return True

def audit_stack_drift(stack_name, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    det_id = cfn.detect_stack_drift(StackName=stack_name)["StackDriftDetectionId"]
    for _ in range(15):
        status_resp = cfn.describe_stack_drift_detection_status(StackDriftDetectionId=det_id)
        if status_resp["DetectionStatus"] == "DETECTION_COMPLETE":
            break
        if status_resp["DetectionStatus"] == "DETECTION_FAILED":
            raise RuntimeError(f"Drift detection failed: {status_resp.get('DetectionStatusReason')}")
        time.sleep(2)
    drifts = []
    paginator = cfn.get_paginator("describe_stack_resource_drifts")
    for page in paginator.paginate(StackName=stack_name, StackResourceDriftStatusFilters=["MODIFIED", "DELETED"]):
        drifts.extend(page.get("StackResourceDrifts", []))
    return {"stack": stack_name, "drift_status": status_resp.get("StackDriftStatus"), "drifted_count": len(drifts)}

def cleanup_resources(stack_name, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    try:
        cfn.describe_stacks(StackName=stack_name)
        return {"cleanup": "AUDIT_READ_ONLY_VERIFIED", "stack": stack_name}
    except ClientError:
        return {"cleanup": "STACK_NOT_FOUND"}
