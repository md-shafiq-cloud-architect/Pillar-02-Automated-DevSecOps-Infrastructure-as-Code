# Topic: IAM Identity Center Permission Set, Managed Policy & Permissions Boundary
# Keywords/Synonyms: sso-admin, create-permission-set, attach-managed-policy-to-permission-set, put-permissions-boundary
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
            "Sid": "SsoAdminPermissionSetHardening",
            "Effect": "Allow",
            "Action": [
                "sso:CreatePermissionSet",
                "sso:DeletePermissionSet",
                "sso:AttachManagedPolicyToPermissionSet",
                "sso:PutPermissionsBoundaryToPermissionSet",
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


def provision_bounded_permission_set(sso_client, instance_arn, ps_name, managed_policy_arn, boundary_policy_arn):
    if len(ps_name) > 32:
        raise ValueError("SSO PermissionSet name cannot exceed 32 characters")
    if not boundary_policy_arn.startswith("arn:aws:iam::"):
        raise ValueError("Valid IAM ManagedPolicyArn is mandatory for PermissionsBoundary")
    try:
        ps_resp = sso_client.create_permission_set(
            Name=ps_name,
            Description="Bounded ReadOnly Engineer PermissionSet",
            InstanceArn=instance_arn,
            SessionDuration="PT2H",
            Tags=[{"Key": "IdentityTier", "Value": "SSO-Bounded"}],
        )
        ps_arn = ps_resp["PermissionSet"]["PermissionSetArn"]
        sso_client.attach_managed_policy_to_permission_set(
            InstanceArn=instance_arn,
            PermissionSetArn=ps_arn,
            ManagedPolicyArn=managed_policy_arn,
        )
        sso_client.put_permissions_boundary_to_permission_set(
            InstanceArn=instance_arn,
            PermissionSetArn=ps_arn,
            PermissionsBoundary={"ManagedPolicyArn": boundary_policy_arn},
        )
        return {"PermissionSetArn": ps_arn, "SessionDuration": "PT2H"}
    except ClientError as exc:
        raise RuntimeError(f"SSO PermissionSet setup failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(sso_client, instance_arn, permission_set_arn):
    try:
        sso_client.delete_permission_set(
            InstanceArn=instance_arn,
            PermissionSetArn=permission_set_arn,
        )
    except ClientError:
        pass
    return {"status": "DELETED_PERMISSION_SET", "PermissionSetArn": permission_set_arn}
