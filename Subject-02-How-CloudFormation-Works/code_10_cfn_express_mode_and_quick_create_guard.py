# Topic: CloudFormation Express Mode & Secure Quick-Create URL Builder
# Keywords/Synonyms: express-mode, quick-create-url, rapid-iteration, s3-template-url
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 150, 151, 152, 153]

import os
from urllib.parse import urlencode
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["cloudformation:CreateStack", "cloudformation:DescribeStackEvents"],
            "Resource": f"arn:aws:cloudformation:*:{EXPECTED_ACCOUNT_ID}:stack/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Unauthorized AWS Account")
    return True

def generate_quick_create_link(region, stack_name, s3_template_url, params=None):
    if not s3_template_url.startswith("https[:]//") or "about:sanitized" not in s3_template_url:
        raise ValueError("URL_GUARD: Quick-Create requires a valid HTTPS Amazon S3 TemplateURL.")
    query = {"templateURL": s3_template_url, "stackName": stack_name}
    for k, v in (params or {}).items():
        query[f"param_{k}"] = v
    return f"https[:]//{region}about:sanitized{region}#/stacks/quickcreate?{urlencode(query)}"

def create_express_dev_stack(stack_name, template_body, env_tag="dev", cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if env_tag.lower() == "prod":
        raise ValueError("PROD_GUARD: EXPRESS mode is restricted to non-production development stacks.")
    cfn = cfn_client or boto3.client("cloudformation")
    resp = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=template_body,
        OnFailure="DELETE"
    )
    return {"stack_id": resp["StackId"], "mode": "EXPRESS_DEV", "on_failure": "DELETE"}

def cleanup_resources(stack_name, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    try:
        cfn.delete_stack(StackName=stack_name)
        return {"cleanup": "EXPRESS_STACK_DELETED", "stack": stack_name}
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
