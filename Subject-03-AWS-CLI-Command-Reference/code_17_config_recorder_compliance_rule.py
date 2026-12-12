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
