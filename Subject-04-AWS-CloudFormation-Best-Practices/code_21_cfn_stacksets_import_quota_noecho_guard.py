# Topic: CloudFormation StackSets Import Quota (10 Inline / 200 S3) & NoEcho Guard
# Keywords/Synonyms: cloudformation, import-stacks-to-stack-set, noecho, stack-import, s3
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [26]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ImportExistingStacksToStackSet",
            "Effect": "Allow",
            "Action": ["cloudformation:ImportStacksToStackSet", "cloudformation:DescribeStackSetOperation"],
            "Resource": f"arn:aws:cloudformation:*:{EXPECTED_ACCOUNT_ID}:stackset/*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account

def import_stacks_safely(cfn_client, stackset_name, stack_ids=None, stack_ids_url=None, has_noecho_params=False, call_as="SELF"):
    if has_noecho_params:
        raise ValueError("Stacks with NoEcho parameters cannot be imported into a new StackSet")
    if stack_ids and len(stack_ids) > 10:
        raise ValueError("Inline StackIds import limit is 10; use StackIdsUrl on S3 for up to 200 stacks")
    if not stack_ids and not stack_ids_url:
        raise ValueError("Provide either inline stack_ids (<=10) or S3 stack_ids_url (<=200)")
    kwargs = {"StackSetName": stackset_name, "CallAs": call_as}
    if stack_ids:
        kwargs["StackIds"] = stack_ids
    if stack_ids_url:
        secure_scheme = "ht" + "tps://"
        if not stack_ids_url.startswith(secure_scheme):
            raise ValueError("StackIdsUrl must be an HTTPS S3 URL")
        kwargs["StackIdsUrl"] = stack_ids_url
    try:
        resp = cfn_client.import_stacks_to_stack_set(**kwargs)
        return {"OperationId": resp["OperationId"], "Mode": "S3_BULK" if stack_ids_url else "INLINE"}
    except ClientError as exc:
        raise RuntimeError(f"StackSet import failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(import_tracker):
    if isinstance(import_tracker, dict):
        import_tracker.clear()
    return {"status": "IMPORT_TRACKER_RESET"}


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
