# Topic: Security Hub Automation Rule & Modern Batch Finding Remediation
# Keywords/Synonyms: securityhub, create-automation-rule, batch-update-findings, get-findings
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [5]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SecurityHubAutomationAndBatchUpdate",
            "Effect": "Allow",
            "Action": [
                "securityhub:CreateAutomationRule",
                "securityhub:BatchDeleteAutomationRules",
                "securityhub:BatchUpdateFindings",
                "securityhub:GetFindings",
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


def escalate_and_batch_update_findings(sh_client, rule_name, finding_identifiers, severity_label="CRITICAL"):
    valid_labels = {"INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
    if severity_label not in valid_labels:
        raise ValueError("Invalid Security Hub Severity Label")
    if not finding_identifiers:
        raise ValueError("At least one FindingIdentifier is required for batch_update_findings")
    try:
        rule_resp = sh_client.create_automation_rule(
            Tags={"Automation": "EscalationGuard"},
            RuleStatus="ENABLED",
            RuleOrder=1,
            RuleName=rule_name,
            Description="Escalate unencrypted storage findings to CRITICAL",
            IsTerminal=False,
            Criteria={"SeverityLabel": [{"Value": "HIGH", "Comparison": "EQUALS"}]},
            Actions=[
                {
                    "Type": "FINDING_FIELDS_UPDATE",
                    "FindingFieldsUpdate": {
                        "Severity": {"Label": severity_label},
                        "Note": {"Text": "Escalated by DevSecOps Guard", "UpdatedBy": "secops-bot"},
                    },
                }
            ],
        )
        upd_resp = sh_client.batch_update_findings(
            FindingIdentifiers=finding_identifiers,
            Severity={"Label": severity_label},
            Workflow={"Status": "NOTIFIED"},
            Note={"Text": "Batch-triaged via modern API", "UpdatedBy": "secops-bot"},
        )
        return {
            "RuleArn": rule_resp["RuleArn"],
            "ProcessedCount": len(upd_resp.get("ProcessedFindings", [])),
        }
    except ClientError as exc:
        raise RuntimeError(f"Security Hub rule/batch update failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(sh_client, rule_arn):
    try:
        sh_client.batch_delete_automation_rules(AutomationRuleArns=[rule_arn])
    except ClientError:
        pass
    return {"status": "DELETED_RULE", "RuleArn": rule_arn}
