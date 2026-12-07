# Topic: CloudFormation Macros & Private Registry Modules Governance
# Keywords/Synonyms: cloudformation-macro, registry-modules, capability-auto-expand, transform
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 160, 161, 162, 163, 164, 165, 166]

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
                "cloudformation:RegisterType",
                "cloudformation:DescribeType",
                "cloudformation:DeregisterType",
                "cloudformation:SetTypeDefaultVersion"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue Account Context")
    return True

def audit_macro_and_module_capabilities(template_dict, provided_capabilities):
    has_transform = "Transform" in template_dict or any(
        "Fn::Transform" in str(v) for v in template_dict.get("Resources", {}).values()
    )
    has_module = any(
        res.get("Type", "").endswith("::MODULE") for res in template_dict.get("Resources", {}).values()
    )
    if (has_transform or has_module) and "CAPABILITY_AUTO_EXPAND" not in provided_capabilities:
        raise PermissionError("CAPABILITY_BLOCK: CAPABILITY_AUTO_EXPAND required for Macros/Modules.")
    return {"auto_expand_verified": True, "has_transform": has_transform, "has_module": has_module}

def verify_registry_module(type_name, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    resp = cfn.describe_type(Type="MODULE", TypeName=type_name)
    return {"type_name": resp.get("TypeName"), "default_version": resp.get("DefaultVersionId")}

def cleanup_resources(type_name, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    try:
        cfn.deregister_type(Type="MODULE", TypeName=type_name)
        return {"cleanup": "MODULE_DEREGISTERED", "type_name": type_name}
    except ClientError:
        return {"cleanup": "MODULE_ALREADY_CLEAN"}
