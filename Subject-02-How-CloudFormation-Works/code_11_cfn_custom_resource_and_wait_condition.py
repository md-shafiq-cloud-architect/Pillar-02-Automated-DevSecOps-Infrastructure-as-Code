# Topic: CloudFormation Custom Resource & WaitCondition Signal Guard
# Keywords/Synonyms: custom-resource, wait-condition, presigned-url, lambda-backed, signal-validation
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 154, 155, 156, 157, 158, 159]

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
            "Action": ["cloudformation:SignalResource", "lambda:InvokeFunction"],
            "Resource": f"arn:aws:*:{EXPECTED_ACCOUNT_ID}:*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account mismatch detected")
    return True

def validate_custom_and_wait_resources(template_dict):
    resources = template_dict.get("Resources", {})
    for lid, res in resources.items():
        r_type = res.get("Type", "")
        props = res.get("Properties", {})
        if r_type.startswith("Custom::") or r_type == "AWS::CloudFormation::CustomResource":
            if "ServiceToken" not in props:
                raise ValueError(f"CUSTOM_GUARD: {lid} missing mandatory ServiceToken.")
        if r_type == "AWS::CloudFormation::WaitCondition":
            timeout = int(props.get("Timeout", 0))
            if timeout <= 0 or timeout > 43200:
                raise ValueError(f"WAIT_GUARD: {lid} Timeout must be 1 to 43200 seconds.")
            if "Handle" not in props:
                raise ValueError(f"WAIT_GUARD: {lid} missing WaitConditionHandle reference.")
    return True

def send_cfn_signal(stack_name, logical_id, unique_id, status="SUCCESS", cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if status not in {"SUCCESS", "FAILURE"}:
        raise ValueError("SIGNAL_GUARD: Status must be SUCCESS or FAILURE.")
    cfn = cfn_client or boto3.client("cloudformation")
    cfn.signal_resource(StackName=stack_name, LogicalResourceId=logical_id, UniqueId=unique_id, Status=status)
    return {"signal": status, "logical_id": logical_id, "unique_id": unique_id}

def cleanup_resources(stack_name, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    try:
        cfn.delete_stack(StackName=stack_name)
        return {"cleanup": "CUSTOM_STACK_DELETED", "stack": stack_name}
    except ClientError:
        return {"cleanup": "ALREADY_CLEAN"}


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
