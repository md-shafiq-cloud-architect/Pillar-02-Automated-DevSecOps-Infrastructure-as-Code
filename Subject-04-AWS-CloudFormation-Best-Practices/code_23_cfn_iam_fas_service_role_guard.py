# Topic: CloudFormation IAM ResourceTypes Guard, FAS Condition & Service Role Audit
# Keywords/Synonyms: iam, cloudformation, viaawsservice, fas, service-role, privilege-escalation
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [32, 33, 34, 36]

import os
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "DenyUnapprovedIamCreationInStacks",
            "Effect": "Deny",
            "Action": ["cloudformation:CreateStack", "cloudformation:UpdateStack"],
            "Resource": f"arn:aws:cloudformation:*:{EXPECTED_ACCOUNT_ID}:stack/*",
            "Condition": {"ForAnyValue:StringLike": {"cloudformation:ResourceTypes": ["AWS::IAM::*"]}},
        },
        {
            "Sid": "BlockDirectKmsCreationViaCloudFormationFAS",
            "Effect": "Deny",
            "Action": "kms:CreateKey",
            "Resource": "*",
            "Condition": {"Bool": {"aws:ViaAWSService": "true"}},
        },
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account

def audit_service_role_and_fas_policy(service_role_actions, iam_policy_doc):
    if "*" in service_role_actions or "iam:*" in service_role_actions:
        raise ValueError("Over-privileged CloudFormation Service Role rejected (irreversible privilege escalation risk)")
    statements = iam_policy_doc.get("Statement", [])
    has_fas_or_rtype_guard = any(
        "aws:ViaAWSService" in str(s.get("Condition", {})) or "cloudformation:ResourceTypes" in str(s.get("Condition", {}))
        for s in statements
    )
    if not has_fas_or_rtype_guard:
        raise ValueError("IAM policy must enforce aws:ViaAWSService or cloudformation:ResourceTypes condition")
    return {"ServiceRoleHardened": True, "FasConditionVerified": True}

def cleanup_resources(policy_audit_state):
    if isinstance(policy_audit_state, dict):
        policy_audit_state.clear()
    return {"status": "CLEARED_FAS_POLICY_STATE"}
