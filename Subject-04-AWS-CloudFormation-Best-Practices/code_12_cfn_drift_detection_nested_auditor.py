# Topic: CloudFormation Stack & Resource Drift Detection Auditor
# Keywords/Synonyms: cloudformation, detect-stack-drift, describe-stack-resource-drifts, drift-detection
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [11]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudFormationDriftDetectionReadOnly",
            "Effect": "Allow",
            "Action": [
                "cloudformation:DetectStackDrift",
                "cloudformation:DescribeStackDriftDetectionStatus",
                "cloudformation:DescribeStackResourceDrifts",
                "cloudformation:BatchDescribeTypeConfigurations",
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

def run_stack_drift_audit(cfn_client, stack_name, fail_on_drift=True):
    if not stack_name:
        raise ValueError("Target stack_name is required for drift detection")
    try:
        det_resp = cfn_client.detect_stack_drift(StackName=stack_name)
        detection_id = det_resp["StackDriftDetectionId"]
        drifts_resp = cfn_client.describe_stack_resource_drifts(
            StackName=stack_name,
            StackResourceDriftStatusFilters=["MODIFIED", "DELETED"],
        )
        drifted_items = drifts_resp.get("StackResourceDrifts", [])
        if drifted_items and fail_on_drift:
            ids = [d["LogicalResourceId"] for d in drifted_items]
            raise ValueError(f"Unmanaged configuration drift detected on: {ids}")
        return {
            "DetectionId": detection_id,
            "StackStatus": "IN_SYNC" if not drifted_items else "DRIFTED",
            "DriftedCount": len(drifted_items),
        }
    except ClientError as exc:
        raise RuntimeError(f"Drift detection failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(drift_log_buffer):
    if isinstance(drift_log_buffer, list):
        drift_log_buffer.clear()
    return {"status": "DRIFT_AUDIT_BUFFER_CLEARED"}


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
