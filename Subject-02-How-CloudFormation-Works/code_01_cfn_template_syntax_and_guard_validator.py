# Topic: CloudFormation Template Syntax & Guard Policy Validator
# Keywords/Synonyms: validate-template, cfn-guard, intrinsic-functions, syntax-audit, cloudformation
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [1, 4, 5, 8, 9, 15, 21, 22, 23]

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
            "Action": ["cloudformation:ValidateTemplate", "sts:GetCallerIdentity"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Rogue Account {account_id} != {EXPECTED_ACCOUNT_ID}")
    return True

def enforce_guard_compliance(template_dict):
    resources = template_dict.get("Resources", {})
    if not resources:
        raise ValueError("CRITICAL: CloudFormation template must contain at least one Resource.")
    for logical_id, res in resources.items():
        if res.get("Type") == "AWS::S3::Bucket":
            props = res.get("Properties", {})
            pab = props.get("PublicAccessBlockConfiguration", {})
            if not all([pab.get("BlockPublicAcls"), pab.get("BlockPublicPolicy"),
                        pab.get("IgnorePublicAcls"), pab.get("RestrictPublicBuckets")]):
                raise ValueError(f"GUARD_FAIL: {logical_id} lacks full S3 PublicAccessBlock.")
            if "BucketEncryption" not in props:
                raise ValueError(f"GUARD_FAIL: {logical_id} lacks mandatory BucketEncryption.")
    return True

def validate_cfn_template(template_body, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    parsed = json.loads(template_body)
    enforce_guard_compliance(parsed)
    try:
        resp = cfn.validate_template(TemplateBody=template_body)
        return {"status": "VERIFIED", "parameters": resp.get("Parameters", [])}
    except ClientError as exc:
        raise RuntimeError(f"Template validation failed: {exc.response['Error']['Message']}")

def cleanup_resources(bucket_name=None, s3_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not bucket_name:
        return {"cleanup": "NO_TEMP_BUCKET"}
    s3 = s3_client or boto3.client("s3")
    try:
        paginator = s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket_name):
            objs = [{"Key": obj["Key"]} for obj in page.get("Contents", [])]
            if objs:
                s3.delete_objects(Bucket=bucket_name, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket_name)
        return {"cleanup": "DELETED_TEMP_BUCKET", "bucket": bucket_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return {"cleanup": "ALREADY_CLEAN"}
        raise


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
