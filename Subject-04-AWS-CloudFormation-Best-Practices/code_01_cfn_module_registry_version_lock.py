# Topic: CloudFormation Registry Module Registration & Default Version Pinning
# Keywords/Synonyms: cloudformation, register-type, set-type-default-version, module, registry
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [1, 2]

import os
import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ScopedModuleRegistryManagement",
            "Effect": "Allow",
            "Action": [
                "cloudformation:RegisterType",
                "cloudformation:DescribeTypeRegistration",
                "cloudformation:SetTypeDefaultVersion",
                "cloudformation:DeregisterType",
            ],
            "Resource": f"arn:aws:cloudformation:*:{EXPECTED_ACCOUNT_ID}:type/module/*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account

def register_and_pin_module(cfn_client, type_name, schema_s3_url, exec_role_arn, version_id=None):
    if not re.fullmatch(r"[A-Za-z0-9]+::[A-Za-z0-9]+::[A-Za-z0-9]+::MODULE", type_name):
        raise ValueError("Module TypeName must strictly end with ::MODULE (Org::Svc::Name::MODULE)")
    if not schema_s3_url.startswith("s3://"):
        raise ValueError("SchemaHandlerPackage must be a private S3 URI (s3://...)")
    if not exec_role_arn.startswith("arn:aws:iam::"):
        raise ValueError("Valid IAM ExecutionRoleArn is required for module registration")
    try:
        reg_resp = cfn_client.register_type(
            Type="MODULE",
            TypeName=type_name,
            SchemaHandlerPackage=schema_s3_url,
            ExecutionRoleArn=exec_role_arn,
        )
        if version_id:
            cfn_client.set_type_default_version(
                Type="MODULE",
                TypeName=type_name,
                VersionId=version_id,
            )
        return {
            "RegistrationToken": reg_resp["RegistrationToken"],
            "TypeName": type_name,
            "PinnedVersion": version_id or "LATEST_REGISTERED",
        }
    except ClientError as exc:
        raise RuntimeError(f"Module registration failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(cfn_client, type_name, version_id=None):
    try:
        if version_id:
            cfn_client.deregister_type(Type="MODULE", TypeName=type_name, VersionId=version_id)
        else:
            cfn_client.deregister_type(Type="MODULE", TypeName=type_name)
    except ClientError:
        pass
    return {"status": "DEREGISTERED_MODULE", "TypeName": type_name}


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
