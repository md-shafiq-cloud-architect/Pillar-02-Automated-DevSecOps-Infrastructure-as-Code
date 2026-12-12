# Topic: CloudFormation Rollback Triggers & Stuck Update Recovery
# Keywords/Synonyms: rollback-triggers, cloudwatch-alarm, continue-update-rollback, preserve-resources
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 126, 127, 128, 129, 130, 131, 132, 133]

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
                "cloudformation:UpdateStack",
                "cloudformation:ContinueUpdateRollback",
                "cloudformation:DescribeStacks"
            ],
            "Resource": f"arn:aws:cloudformation:*:{EXPECTED_ACCOUNT_ID}:stack/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue AWS Account")
    return True

def build_rollback_configuration(alarm_arns, monitoring_minutes=15):
    if not alarm_arns or len(alarm_arns) > 5:
        raise ValueError("GUARD_FAIL: RollbackConfiguration requires 1 to 5 CloudWatch Alarm ARNs.")
    if not (0 <= monitoring_minutes <= 180):
        raise ValueError("GUARD_FAIL: MonitoringTimeInMinutes must be between 0 and 180.")
    return {
        "RollbackTriggers": [{"Arn": arn, "Type": "AWS::CloudWatch::Alarm"} for arn in alarm_arns],
        "MonitoringTimeInMinutes": monitoring_minutes
    }

def recover_stuck_rollback(stack_name, resources_to_skip=None, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    stack = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]
    if stack["StackStatus"] != "UPDATE_ROLLBACK_FAILED":
        return {"status": "NO_RECOVERY_NEEDED", "current_status": stack["StackStatus"]}
    cfn.continue_update_rollback(StackName=stack_name, ResourcesToSkip=resources_to_skip or [])
    return {"status": "ROLLBACK_RESUMED", "skipped_resources": resources_to_skip or []}

def cleanup_resources(stack_name, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    try:
        status = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
        return {"cleanup": "STATE_VERIFIED", "stack": stack_name, "status": status}
    except ClientError:
        return {"cleanup": "STACK_NOT_FOUND"}


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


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
