# Topic: AWS Config Recorder Activation & Managed Compliance Rule Enforcement
# Keywords/Synonyms: configservice, start-configuration-recorder, put-config-rule, describe-compliance
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [9]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ConfigRecorderAndManagedRuleControl",
            "Effect": "Allow",
            "Action": [
                "config:StartConfigurationRecorder",
                "config:StopConfigurationRecorder",
                "config:PutConfigRule",
                "config:DeleteConfigRule",
                "config:DescribeComplianceByConfigRule",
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


def start_recorder_and_put_rule(cfg_client, recorder_name, rule_name, source_identifier="S3_BUCKET_PUBLIC_READ_PROHIBITED"):
    if not recorder_name or not rule_name:
        raise ValueError("Both recorder_name and rule_name are required")
    try:
        cfg_client.start_configuration_recorder(ConfigurationRecorderName=recorder_name)
        cfg_client.put_config_rule(
            ConfigRule={
                "ConfigRuleName": rule_name,
                "Description": "Enforce S3 public read prohibition across account",
                "Scope": {"ComplianceResourceTypes": ["AWS::S3::Bucket"]},
                "Source": {
                    "Owner": "AWS",
                    "SourceIdentifier": source_identifier,
                },
                "ConfigRuleState": "ACTIVE",
            },
            Tags=[{"Key": "ComplianceGuard", "Value": "Enabled"}],
        )
        comp = cfg_client.describe_compliance_by_config_rule(ConfigRuleNames=[rule_name])
        return {"Recorder": recorder_name, "RuleName": rule_name, "RulesFound": len(comp.get("ComplianceByConfigRules", []))}
    except ClientError as exc:
        raise RuntimeError(f"AWS Config rule setup failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(cfg_client, recorder_name, rule_name):
    try:
        cfg_client.delete_config_rule(ConfigRuleName=rule_name)
    except ClientError:
        pass
    try:
        cfg_client.stop_configuration_recorder(ConfigurationRecorderName=recorder_name)
    except ClientError:
        pass
    return {"status": "STOPPED_AND_DELETED", "RuleName": rule_name}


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
