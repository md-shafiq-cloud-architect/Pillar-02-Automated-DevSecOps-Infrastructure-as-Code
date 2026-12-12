# Topic: IAM Identity Center Account Assignment & ABAC Attribute Access Control
# Keywords/Synonyms: sso-admin, create-account-assignment, create-instance-access-control-attribute-configuration, abac
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [12]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SsoAdminAssignmentAndAbacControl",
            "Effect": "Allow",
            "Action": [
                "sso:CreateAccountAssignment",
                "sso:DeleteAccountAssignment",
                "sso:CreateInstanceAccessControlAttributeConfiguration",
                "sso:DeleteInstanceAccessControlAttributeConfiguration",
            ],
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


def assign_account_and_enable_abac(sso_client, instance_arn, permission_set_arn, principal_id, principal_type="GROUP"):
    if principal_type not in {"USER", "GROUP"}:
        raise ValueError("PrincipalType must be USER or GROUP")
    if not principal_id:
        raise ValueError("Valid IAM Identity Center PrincipalId GUID is required")
    try:
        sso_client.create_instance_access_control_attribute_configuration(
            InstanceArn=instance_arn,
            InstanceAccessControlAttributeConfiguration={
                "AccessControlAttributes": [
                    {"Key": "Department", "Value": {"Source": ["${path:enterprise.department}"]}},
                    {"Key": "CostCenter", "Value": {"Source": ["${path:enterprise.costCenter}"]}},
                ]
            },
        )
        assign_resp = sso_client.create_account_assignment(
            InstanceArn=instance_arn,
            TargetId=EXPECTED_ACCOUNT_ID,
            TargetType="AWS_ACCOUNT",
            PermissionSetArn=permission_set_arn,
            PrincipalType=principal_type,
            PrincipalId=principal_id,
        )
        status = assign_resp["AccountAssignmentCreationStatus"]
        return {"RequestId": status["RequestId"], "Status": status["Status"]}
    except ClientError as exc:
        raise RuntimeError(f"SSO assignment/ABAC failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(sso_client, instance_arn, permission_set_arn, principal_id, principal_type="GROUP"):
    try:
        sso_client.delete_account_assignment(
            InstanceArn=instance_arn,
            TargetId=EXPECTED_ACCOUNT_ID,
            TargetType="AWS_ACCOUNT",
            PermissionSetArn=permission_set_arn,
            PrincipalType=principal_type,
            PrincipalId=principal_id,
        )
    except ClientError:
        pass
    try:
        sso_client.delete_instance_access_control_attribute_configuration(InstanceArn=instance_arn)
    except ClientError:
        pass
    return {"status": "CLEANED_SSO_ASSIGNMENT_AND_ABAC"}
