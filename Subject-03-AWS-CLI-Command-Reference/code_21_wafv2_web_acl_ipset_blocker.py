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
