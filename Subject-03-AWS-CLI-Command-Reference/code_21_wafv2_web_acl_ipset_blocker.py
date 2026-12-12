# Topic: AWS WAFv2 Regional Web ACL & Malicious IPSet Enforcement
# Keywords/Synonyms: wafv2, create-web-acl, create-ip-set, delete-web-acl, delete-ip-set
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [11]

import ipaddress
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "WafV2WebAclAndIpSetProtection",
            "Effect": "Allow",
            "Action": [
                "wafv2:CreateIPSet",
                "wafv2:DeleteIPSet",
                "wafv2:CreateWebACL",
                "wafv2:DeleteWebACL",
            ],
            "Resource": f"arn:aws:wafv2:*:{EXPECTED_ACCOUNT_ID}:regional/*",
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account


def deploy_wafv2_ip_blocker(waf_client, ipset_name, acl_name, malicious_cidrs, scope="REGIONAL"):
    if scope not in {"REGIONAL", "CLOUDFRONT"}:
        raise ValueError("WAFv2 scope must be REGIONAL or CLOUDFRONT")
    if not malicious_cidrs:
        raise ValueError("Provide at least one CIDR block to populate WAFv2 IPSet")
    for cidr in malicious_cidrs:
        net = ipaddress.ip_network(cidr, strict=False)
        if net.prefixlen == 0:
            raise ValueError("Blocking 0.0.0.0/0 entire internet is prohibited")
    try:
        ip_resp = waf_client.create_ip_set(
            Name=ipset_name,
            Scope=scope,
            Description="Blocked threat actor CIDR list",
            IPAddressVersion="IPV4",
            Addresses=malicious_cidrs,
        )
        ip_summary = ip_resp["Summary"]
        acl_resp = waf_client.create_web_acl(
            Name=acl_name,
            Scope=scope,
            DefaultAction={"Allow": {}},
            Description="Modern WAFv2 WebACL blocking known malicious IPs",
            Rules=[
                {
                    "Name": "BlockMaliciousIPSetRule",
                    "Priority": 1,
                    "Statement": {"IPSetReferenceStatement": {"ARN": ip_summary["ARN"]}},
                    "Action": {"Block": {}},
                    "VisibilityConfig": {
                        "SampledRequestsEnabled": True,
                        "CloudWatchMetricsEnabled": True,
                        "MetricName": "BlockMaliciousIPs",
                    },
                }
            ],
            VisibilityConfig={
                "SampledRequestsEnabled": True,
                "CloudWatchMetricsEnabled": True,
                "MetricName": acl_name,
            },
        )
        return {"WebACL": acl_resp["Summary"], "IPSet": ip_summary}
    except ClientError as exc:
        raise RuntimeError(f"WAFv2 deployment failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(waf_client, acl_summary, ipset_summary, scope="REGIONAL"):
    try:
        waf_client.delete_web_acl(
            Name=acl_summary["Name"],
            Scope=scope,
            Id=acl_summary["Id"],
            LockToken=acl_summary["LockToken"],
        )
    except ClientError:
        pass
    try:
        waf_client.delete_ip_set(
            Name=ipset_summary["Name"],
            Scope=scope,
            Id=ipset_summary["Id"],
            LockToken=ipset_summary["LockToken"],
        )
    except ClientError:
        pass
    return {"status": "DELETED_WAFV2_RESOURCES"}
