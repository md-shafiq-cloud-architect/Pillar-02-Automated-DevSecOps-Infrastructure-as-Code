# Topic: CloudFormation StackSets Target Account Gates & Stack Import Guard
# Keywords/Synonyms: target-account-gate, stackset-import, lambda-gate, failure-tolerance, pre-deployment-gate
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 78, 84, 85, 86, 87, 88, 231]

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
            "Action": ["lambda:GetFunction", "cloudformation:ImportStacksToStackSet"],
            "Resource": "*"
        }
    ]
}
GATE_FUNCTION_NAME = "AWSCloudFormationStackSetAccountGate"

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account verification failed")
    return True

def verify_target_account_gate_and_import(stackset_name, stack_ids, lambda_client=None, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    lam = lambda_client or boto3.client("lambda")
    cfn = cfn_client or boto3.client("cloudformation")
    lam.get_function(FunctionName=GATE_FUNCTION_NAME)
    if len(stack_ids) > 10:
        raise ValueError("QUOTA_GUARD: Direct StackIds import supports maximum 10 stacks per call.")
    resp = cfn.import_stacks_to_stack_set(StackSetName=stackset_name, StackIds=stack_ids)
    return {"gate_verified": GATE_FUNCTION_NAME, "import_operation_id": resp["OperationId"]}

def cleanup_resources(lambda_client=None, sts_client=None):
    verify_account_lock(sts_client)
    lam = lambda_client or boto3.client("lambda")
    try:
        lam.get_function(FunctionName=GATE_FUNCTION_NAME)
        return {"cleanup": "GATE_RETAINED_FOR_GOVERNANCE", "function": GATE_FUNCTION_NAME}
    except ClientError:
        return {"cleanup": "NO_GATE_FOUND"}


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
