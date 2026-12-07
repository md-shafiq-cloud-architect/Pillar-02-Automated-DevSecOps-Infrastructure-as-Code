# Topic: CloudFormation Dynamic References & NoEcho Secret Guard
# Keywords/Synonyms: dynamic-references, secretsmanager, ssm-secure, noecho, credential-scanner
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [6, 10, 33, 34, 35, 36, 148, 218]

import os
import re
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["secretsmanager:GetSecretValue", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": f"arn:aws:secretsmanager:*:{EXPECTED_ACCOUNT_ID}:secret:cfn/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account mismatch {account_id}")
    return True

def scan_template_for_hardcoded_secrets(template_dict):
    raw_text = json.dumps(template_dict)
    if re.search(r"\{\{resolve:(ssm-secure|secretsmanager):[^}]+\\\}\}", raw_text):
        raise ValueError("SYNTAX_BLOCK: Dynamic reference must never end with a trailing backslash.")
    for out_key, out_val in template_dict.get("Outputs", {}).items():
        if any(word in out_key.lower() for word in ["password", "secret", "token"]):
            raise ValueError(f"LEAK_BLOCK: Sensitive key {out_key} exposed in Outputs.")
    for param_name, param_cfg in template_dict.get("Parameters", {}).items():
        if any(word in param_name.lower() for word in ["password", "secret", "apikey"]):
            if not param_cfg.get("NoEcho", False):
                raise ValueError(f"SECURITY_BLOCK: Parameter {param_name} missing NoEcho: true.")
            if "Default" in param_cfg and not str(param_cfg["Default"]).startswith("{{resolve:"):
                raise ValueError(f"CREDENTIAL_LEAK: Hardcoded Default in {param_name}.")
    return True

def verify_dynamic_secret_reference(secret_name, sm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    sm = sm_client or boto3.client("secretsmanager")
    try:
        sm.describe_secret(SecretId=secret_name)
        return f"{{{{resolve:secretsmanager:{secret_name}:SecretString:password}}}}"
    except ClientError as exc:
        raise RuntimeError(f"Secret reference validation failed: {exc.response['Error']['Message']}")

def cleanup_resources(secret_name=None, sm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not secret_name:
        return {"cleanup": "NO_SECRET_SPECIFIED"}
    sm = sm_client or boto3.client("secretsmanager")
    try:
        sm.delete_secret(SecretId=secret_name, ForceDeleteWithoutRecovery=True)
        return {"cleanup": "SECRET_PURGED", "secret": secret_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"cleanup": "ALREADY_CLEAN"}
        raise
