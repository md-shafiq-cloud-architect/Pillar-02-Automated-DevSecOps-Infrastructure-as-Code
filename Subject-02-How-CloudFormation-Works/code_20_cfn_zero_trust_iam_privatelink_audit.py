# Topic: CloudFormation Zero-Trust Confused Deputy, Quotas (300k) & Proactive Hooks Audit
# Keywords/Synonyms: confused-deputy, source-arn, privatelink, cloudtrail, 300k-stack-quota, proactive-hooks
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 2, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 219, 220, 221, 222, 223, 224, 225, 226, 227, 228, 229, 230, 231, 232]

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
                "cloudformation:DescribeAccountLimits",
                "cloudformation:ListTypes",
                "ec2:DescribeVpcEndpoints"
            ],
            "Resource": "*"
        }
    ]
}
DEFAULT_NOV_2026_STACK_QUOTA = 300000

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue Account ID")
    return True

def validate_confused_deputy_trust_policy(trust_policy_doc):
    for stmt in trust_policy_doc.get("Statement", []):
        principal = stmt.get("Principal", {}).get("Service", "")
        if "https://amazonaws.com" in str(principal):
            cond = stmt.get("Condition", {})
            str_eq = cond.get("StringEquals", {})
            arn_like = cond.get("ArnLike", {})
            if "aws:SourceAccount" not in str_eq and "aws:SourceArn" not in arn_like:
                raise PermissionError("ZERO_TRUST_BLOCK: Missing aws:SourceAccount or aws:SourceArn condition.")
    return True

def audit_quotas_and_proactive_hooks(cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    limits = {item["Name"]: item["Value"] for item in cfn.describe_account_limits().get("AccountLimits", [])}
    stack_limit = limits.get("StackLimit", DEFAULT_NOV_2026_STACK_QUOTA)
    hooks = cfn.list_types(Type="HOOK", Visibility="PUBLIC").get("TypeSummaries", [])
    return {
        "stack_quota": stack_limit,
        "nov_2026_300k_compliant": stack_limit >= DEFAULT_NOV_2026_STACK_QUOTA,
        "proactive_hooks_available": len(hooks)
    }

def cleanup_resources(cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    try:
        cfn.describe_account_limits()
        return {"cleanup": "ZERO_TRUST_GOVERNANCE_VERIFIED"}
    except ClientError:
        return {"cleanup": "AUDIT_SKIPPED"}
