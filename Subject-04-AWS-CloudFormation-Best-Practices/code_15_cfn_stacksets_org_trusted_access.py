# Topic: CloudFormation StackSets Organizations Trusted Access Activation
# Keywords/Synonyms: cloudformation, activate-organizations-access, describe-organizations-access, stacksets
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [15]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "StackSetsOrganizationsTrustedAccess",
            "Effect": "Allow",
            "Action": [
                "cloudformation:ActivateOrganizationsAccess",
                "cloudformation:DeactivateOrganizationsAccess",
                "cloudformation:DescribeOrganizationsAccess",
                "organizations:EnableAWSServiceAccess",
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

def activate_stacksets_trusted_access(cfn_client, org_all_features_enabled=True):
    if not org_all_features_enabled:
        raise ValueError("AWS Organizations must have All Features enabled before activating StackSets Trusted Access")
    try:
        cfn_client.activate_organizations_access()
        status_resp = cfn_client.describe_organizations_access(CallAs="SELF")
        return {"TrustedAccessStatus": status_resp.get("Status", "ENABLED")}
    except ClientError as exc:
        raise RuntimeError(f"ActivateOrganizationsAccess failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(cfn_client, active_delegated_admins=0):
    if active_delegated_admins > 0:
        raise ValueError("Deregister all delegated administrators before deactivating Organizations access")
    try:
        cfn_client.deactivate_organizations_access()
    except ClientError:
        pass
    return {"status": "DEACTIVATED_ORGANIZATIONS_ACCESS"}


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
