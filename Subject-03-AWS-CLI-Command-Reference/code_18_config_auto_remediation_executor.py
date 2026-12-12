# Topic: AWS Config SSM Auto-Remediation Configuration & On-Demand Execution
# Keywords/Synonyms: configservice, put-remediation-configurations, start-remediation-execution, ssm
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
            "Sid": "ConfigAutoRemediationExecution",
            "Effect": "Allow",
            "Action": [
                "config:PutRemediationConfigurations",
                "config:DeleteRemediationConfiguration",
                "config:StartRemediationExecution",
                "ssm:StartAutomationExecution",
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


def configure_and_trigger_remediation(cfg_client, rule_name, ssm_doc_name, role_arn, resource_keys):
    if not role_arn.startswith("arn:aws:iam::"):
        raise ValueError("Valid IAM AutomationAssumeRole ARN is required")
    if not resource_keys or len(resource_keys) > 100:
        raise ValueError("Provide between 1 and 100 ResourceKeys for remediation")
    try:
        rem_resp = cfg_client.put_remediation_configurations(
            RemediationConfigurations=[
                {
                    "ConfigRuleName": rule_name,
                    "TargetType": "SSM_DOCUMENT",
                    "TargetId": ssm_doc_name,
                    "Parameters": {
                        "AutomationAssumeRole": {"StaticValue": {"Values": [role_arn]}},
                    },
                    "Automatic": True,
                    "MaximumAutomaticAttempts": 3,
                    "RetryAttemptSeconds": 60,
                }
            ]
        )
        if rem_resp.get("FailedBatches"):
            raise RuntimeError(f"Remediation config failed: {rem_resp['FailedBatches']}")
        exec_resp = cfg_client.start_remediation_execution(
            ConfigRuleName=rule_name,
            ResourceKeys=resource_keys,
        )
        return {"RuleName": rule_name, "FailedItems": len(exec_resp.get("FailedItems", []))}
    except ClientError as exc:
        raise RuntimeError(f"Config remediation failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(cfg_client, rule_name):
    try:
        cfg_client.delete_remediation_configuration(ConfigRuleName=rule_name)
    except ClientError:
        pass
    return {"status": "DELETED_REMEDIATION", "RuleName": rule_name}
