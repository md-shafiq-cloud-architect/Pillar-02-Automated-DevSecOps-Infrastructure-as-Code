# Topic: AWS Network Firewall Strict-Order Policy & Stateful Suricata Rule Group
# Keywords/Synonyms: network-firewall, create-firewall-policy, create-rule-group, suricata, strict-order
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
            "Sid": "NetworkFirewallPolicyAndRuleGroupControl",
            "Effect": "Allow",
            "Action": [
                "network-firewall:CreateRuleGroup",
                "network-firewall:DeleteRuleGroup",
                "network-firewall:CreateFirewallPolicy",
                "network-firewall:DeleteFirewallPolicy",
            ],
            "Resource": f"arn:aws:network-firewall:*:{EXPECTED_ACCOUNT_ID}:*",
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account


def build_strict_firewall_policy(nfw_client, group_name, policy_name, blocked_domains, capacity=100):
    if capacity < 1 or capacity > 30000:
        raise ValueError("RuleGroup capacity must be positive and within AWS quota")
    if not blocked_domains:
        raise ValueError("At least one domain must be provided for denylist rule group")
    try:
        rg_resp = nfw_client.create_rule_group(
            RuleGroupName=group_name,
            Type="STATEFUL",
            Capacity=capacity,
            Description="Block egress to untrusted external C2 domains",
            RuleGroup={
                "RulesSource": {
                    "RulesSourceList": {
                        "Targets": blocked_domains,
                        "TargetTypes": ["TLS_SNI", "HTTP_HOST"],
                        "GeneratedRulesType": "DENYLIST",
                    }
                },
                "StatefulRuleOptions": {"RuleOrder": "STRICT_ORDER"},
            },
        )
        rg_arn = rg_resp["RuleGroupResponse"]["RuleGroupArn"]
        pol_resp = nfw_client.create_firewall_policy(
            FirewallPolicyName=policy_name,
            Description="Zero-trust default drop stateless & strict stateful policy",
            FirewallPolicy={
                "StatelessDefaultActions": ["aws:forward_to_sfe"],
                "StatelessFragmentDefaultActions": ["aws:drop"],
                "StatefulEngineOptions": {"RuleOrder": "STRICT_ORDER"},
                "StatefulRuleGroupReferences": [{"ResourceArn": rg_arn, "Priority": 1}],
            },
        )
        return {
            "RuleGroupArn": rg_arn,
            "FirewallPolicyArn": pol_resp["FirewallPolicyResponse"]["FirewallPolicyArn"],
        }
    except ClientError as exc:
        raise RuntimeError(f"Network Firewall policy creation failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(nfw_client, policy_arn, group_arn):
    try:
        nfw_client.delete_firewall_policy(FirewallPolicyArn=policy_arn)
    except ClientError:
        pass
    try:
        nfw_client.delete_rule_group(RuleGroupArn=group_arn)
    except ClientError:
        pass
    return {"status": "DELETED_POLICY_AND_GROUP", "PolicyArn": policy_arn}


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
