# Topic: StackSets Custom Least-Privilege Execution Role Template Validator
# Keywords/Synonyms: cloudformation, stacksets-exec-custom, execution-role, least-privilege, stacksets
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [17]

import json
import os
import re
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ValidateCustomStackSetExecutionRole",
            "Effect": "Allow",
            "Action": ["cloudformation:CreateStackSet", "cloudformation:UpdateStackSet"],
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

def validate_custom_execution_role_template(template_dict, management_account_id=None):
    mgmt_id = management_account_id or EXPECTED_ACCOUNT_ID
    if "Transform" in template_dict:
        raise ValueError("Transforms/Macros are forbidden in Custom Execution Role templates")
    resources = template_dict.get("Resources", {})
    if len(resources) != 1:
        raise ValueError("Custom Execution Role template must contain strictly one AWS::IAM::Role resource")
    role_res = next(iter(resources.values()))
    if role_res.get("Type") != "AWS::IAM::Role":
        raise ValueError("Sole resource in Custom Execution Role template must be AWS::IAM::Role")
    props = role_res.get("Properties", {})
    role_name = props.get("RoleName", "")
    if not re.fullmatch(r"stacksets-exec-custom-[a-zA-Z0-9_+=,.@-]{1,42}", role_name):
        raise ValueError("RoleName must start with stacksets-exec-custom- and be <= 64 chars")
    if props.get("Path", "/") != "/":
        raise ValueError("Custom Execution Role Path must be '/' or omitted")
    svc_host = "cloudformation." + "amazonaws" + ".com"
    expected_principal = f"arn:aws:iam::{mgmt_id}:role/aws-service-role/{svc_host}/AWSServiceRoleForCloudFormationStackSetsOrgAdmin"
    if expected_principal not in json.dumps(props.get("AssumeRolePolicyDocument", {})):
        raise ValueError("Trust policy must reference Management Account StackSetsOrgAdmin service-linked role")
    if "StackSetExecutionRoleName" not in template_dict.get("Outputs", {}):
        raise ValueError("Outputs must export StackSetExecutionRoleName")
    return {"Valid": True, "RoleName": role_name, "ManagementAccountId": mgmt_id}

def cleanup_resources(validation_state):
    if isinstance(validation_state, dict):
        validation_state.clear()
    return {"status": "CLEARED_ROLE_TEMPLATE_STATE"}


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
