# Topic: CloudFormation Rollback Triggers & Stuck Update Recovery
# Keywords/Synonyms: rollback-triggers, cloudwatch-alarm, continue-update-rollback, preserve-resources
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 126, 127, 128, 129, 130, 131, 132, 133]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "cloudformation:UpdateStack",
                "cloudformation:ContinueUpdateRollback",
                "cloudformation:DescribeStacks"
            ],
            "Resource": f"arn:aws:cloudformation:*:{EXPECTED_ACCOUNT_ID}:stack/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue AWS Account")
    return True

def build_rollback_configuration(alarm_arns, monitoring_minutes=15):
    if not alarm_arns or len(alarm_arns) > 5:
        raise ValueError("GUARD_FAIL: RollbackConfiguration requires 1 to 5 CloudWatch Alarm ARNs.")
    if not (0 <= monitoring_minutes <= 180):
        raise ValueError("GUARD_FAIL: MonitoringTimeInMinutes must be between 0 and 180.")
    return {
        "RollbackTriggers": [{"Arn": arn, "Type": "AWS::CloudWatch::Alarm"} for arn in alarm_arns],
        "MonitoringTimeInMinutes": monitoring_minutes
    }

def recover_stuck_rollback(stack_name, resources_to_skip=None, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    stack = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]
    if stack["StackStatus"] != "UPDATE_ROLLBACK_FAILED":
        return {"status": "NO_RECOVERY_NEEDED", "current_status": stack["StackStatus"]}
    cfn.continue_update_rollback(StackName=stack_name, ResourcesToSkip=resources_to_skip or [])
    return {"status": "ROLLBACK_RESUMED", "skipped_resources": resources_to_skip or []}

def cleanup_resources(stack_name, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    try:
        status = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
        return {"cleanup": "STATE_VERIFIED", "stack": stack_name, "status": status}
    except ClientError:
        return {"cleanup": "STACK_NOT_FOUND"}
