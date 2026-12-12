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
