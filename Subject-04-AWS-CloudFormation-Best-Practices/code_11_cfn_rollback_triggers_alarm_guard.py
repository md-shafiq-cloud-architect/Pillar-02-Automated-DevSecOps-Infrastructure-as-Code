# Topic: CloudFormation Automated Stack Rollback Triggers & CloudWatch Alarm Guard
# Keywords/Synonyms: cloudformation, rollback-configuration, rollback-triggers, cloudwatch-alarm
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [12]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "StackUpdateWithRollbackTriggers",
            "Effect": "Allow",
            "Action": [
                "cloudformation:UpdateStack",
                "cloudformation:CancelUpdateStack",
                "cloudwatch:DescribeAlarms",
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

def update_stack_with_rollback_triggers(cfn_client, stack_name, template_dict, alarm_arns, monitoring_minutes=10):
    if not alarm_arns or len(alarm_arns) > 5:
        raise ValueError("RollbackConfiguration requires between 1 and 5 CloudWatch Alarm ARNs")
    if monitoring_minutes < 0 or monitoring_minutes > 180:
        raise ValueError("MonitoringTimeInMinutes must be between 0 and 180 minutes")
    triggers = []
    for arn in alarm_arns:
        if not arn.startswith("arn:aws:cloudwatch:"):
            raise ValueError(f"Invalid CloudWatch Alarm ARN: {arn}")
        triggers.append({"Arn": arn, "Type": "AWS::CloudWatch::Alarm"})
    try:
        resp = cfn_client.update_stack(
            StackName=stack_name,
            TemplateBody=json.dumps(template_dict),
            RollbackConfiguration={
                "RollbackTriggers": triggers,
                "MonitoringTimeInMinutes": monitoring_minutes,
            },
            Capabilities=["CAPABILITY_NAMED_IAM"],
        )
        return {"StackId": resp["StackId"], "MonitoringMinutes": monitoring_minutes, "TriggersCount": len(triggers)}
    except ClientError as exc:
        raise RuntimeError(f"Stack update with rollback triggers failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(cfn_client, stack_name):
    try:
        cfn_client.cancel_update_stack(StackName=stack_name)
    except ClientError:
        pass
    return {"status": "CANCELLED_UPDATE_IF_ACTIVE", "StackName": stack_name}
