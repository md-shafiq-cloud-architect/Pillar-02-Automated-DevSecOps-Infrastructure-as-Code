# Topic: CloudFormation Offline Template Schema, Intrinsic & StateMachine Validator
# Keywords/Synonyms: cloudformation, validate-template, cfn-validate, intrinsic-functions, schema
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [6, 20]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "TemplateSyntaxAndSchemaValidation",
            "Effect": "Allow",
            "Action": ["cloudformation:ValidateTemplate", "cloudformation:DescribeType"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account

def run_strict_template_validation(template_dict, strict_warnings=True, cfn_client=None):
    if not isinstance(template_dict, dict) or "Resources" not in template_dict or not template_dict["Resources"]:
        raise ValueError("Template must define a non-empty Resources section")
    logical_ids = set(template_dict["Resources"].keys())
    param_ids = set(template_dict.get("Parameters", {}).keys())
    valid_refs = logical_ids | param_ids | {"AWS::AccountId", "AWS::Region", "AWS::Partition", "AWS::StackName", "AWS::NoValue"}
    warnings = []

    def walk(node):
        if isinstance(node, dict):
            if "Ref" in node and isinstance(node["Ref"], str) and node["Ref"] not in valid_refs:
                raise ValueError(f"Broken Ref target detected: {node['Ref']}")
            if "Fn::GetAtt" in node and isinstance(node["Fn::GetAtt"], list) and node["Fn::GetAtt"][0] not in logical_ids:
                raise ValueError(f"Broken Fn::GetAtt logical ID: {node['Fn::GetAtt'][0]}")
            if node.get("Type") == "AWS::StepFunctions::StateMachine":
                props = node.get("Properties", {})
                if "DefinitionString" not in props and "Definition" not in props and "DefinitionS3Location" not in props:
                    raise ValueError("StateMachine missing Definition/DefinitionString/DefinitionS3Location")
            for val in node.values():
                walk(val)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(template_dict)
    if "Description" not in template_dict:
        warnings.append("Missing top-level Description")
    if warnings and strict_warnings:
        raise ValueError(f"Strict mode rejected warnings: {warnings}")
    if cfn_client:
        try:
            cfn_client.validate_template(TemplateBody=json.dumps(template_dict))
        except ClientError as exc:
            raise RuntimeError(f"AWS ValidateTemplate error: {exc.response['Error']['Code']}") from exc
    return {"ExitCode": 0, "ValidatedResources": len(logical_ids), "Warnings": warnings}

def cleanup_resources(validation_report):
    if isinstance(validation_report, dict):
        validation_report.clear()
    return {"status": "VALIDATION_REPORT_PURGED"}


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
