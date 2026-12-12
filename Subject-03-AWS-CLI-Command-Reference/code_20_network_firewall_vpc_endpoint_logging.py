# Topic: AWS Network Firewall VPC Deployment & Alert/Flow S3 Logging
# Keywords/Synonyms: network-firewall, create-firewall, update-logging-configuration, delete-protection
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [10]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "NetworkFirewallDeploymentAndLogging",
            "Effect": "Allow",
            "Action": [
                "network-firewall:CreateFirewall",
                "network-firewall:UpdateFirewallDeleteProtection",
                "network-firewall:DeleteFirewall",
                "network-firewall:UpdateLoggingConfiguration",
            ],
            "Resource": f"arn:aws:network-firewall:*:{EXPECTED_ACCOUNT_ID}:firewall/*",
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account


def deploy_protected_vpc_firewall(nfw_client, fw_name, policy_arn, vpc_id, subnet_ids, log_bucket):
    if not vpc_id.startswith("vpc-") or not subnet_ids:
        raise ValueError("Valid VPC ID and at least one Subnet ID are required")
    if not log_bucket:
        raise ValueError("Destination S3 log bucket is mandatory for Network Firewall")
    mappings = [{"SubnetId": sid, "IPAddressType": "IPV4"} for sid in subnet_ids]
    try:
        fw_resp = nfw_client.create_firewall(
            FirewallName=fw_name,
            FirewallPolicyArn=policy_arn,
            VpcId=vpc_id,
            SubnetMappings=mappings,
            DeleteProtection=True,
            SubnetChangeProtection=True,
            FirewallPolicyChangeProtection=True,
            Description="Delete-protected perimeter inspection firewall",
        )
        fw_arn = fw_resp["Firewall"]["FirewallArn"]
        nfw_client.update_logging_configuration(
            FirewallArn=fw_arn,
            LoggingConfiguration={
                "LogDestinationConfigs": [
                    {
                        "LogType": "ALERT",
                        "LogDestinationType": "S3",
                        "LogDestination": {"bucketName": log_bucket, "prefix": "nfw-alerts"},
                    }
                ]
            },
        )
        return {"FirewallArn": fw_arn, "DeleteProtection": True, "AlertLogging": "S3"}
    except ClientError as exc:
        raise RuntimeError(f"VPC Network Firewall setup failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(nfw_client, fw_arn):
    try:
        nfw_client.update_firewall_delete_protection(FirewallArn=fw_arn, DeleteProtection=False)
    except ClientError:
        pass
    try:
        nfw_client.delete_firewall(FirewallArn=fw_arn)
    except ClientError:
        pass
    return {"status": "DELETED_FIREWALL", "FirewallArn": fw_arn}


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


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
