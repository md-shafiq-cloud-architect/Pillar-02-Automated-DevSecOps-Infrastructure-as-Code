# Topic: Code 16 Alb Fargate Healthcheck Guard
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
import json
import boto3
from botocore.exceptions import ClientError
# Linked Notes: Pillar-02 Subject-01 -> Notes [8, 27]

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
TARGET_GROUP_NAME = "cicd-workshop-hello-tg"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ALBTargetGroupHealthCheckControl",
            "Effect": "Allow",
            "Action": [
                "elasticloadbalancing:CreateTargetGroup",
                "elasticloadbalancing:DescribeTargetGroups",
                "elasticloadbalancing:ModifyTargetGroup",
                "elasticloadbalancing:DeleteTargetGroup"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock mismatch: {account_id}")
    return account_id

def ensure_fast_healthcheck_tg(elbv2_client, vpc_id):
    try:
        existing = elbv2_client.describe_target_groups(Names=[TARGET_GROUP_NAME]).get("TargetGroups", [])
        if existing:
            return {"status": "exists", "tg_arn": existing[0]["TargetGroupArn"]}
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TargetGroupNotFound":
            raise
    resp = elbv2_client.create_target_group(
        Name=TARGET_GROUP_NAME,
        Protocol="HTTP",
        Port=8081,
        VpcId=vpc_id,
        TargetType="ip",
        HealthCheckProtocol="HTTP",
        HealthCheckPath="/healthcheck",
        HealthCheckIntervalSeconds=6,
        HealthCheckTimeoutSeconds=5,
        HealthyThresholdCount=2,
        UnhealthyThresholdCount=2
    )
    return {"status": "created", "tg_arn": resp["TargetGroups"][0]["TargetGroupArn"]}

def cleanup_resources(elbv2_client, tg_arn):
    try:
        elbv2_client.delete_target_group(TargetGroupArn=tg_arn)
        return {"status": "deleted", "tg_arn": tg_arn}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "TargetGroupNotFound":
            return {"status": "already_absent"}
        raise

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    elbv2 = boto3.client("elbv2", region_name=REGION)
    verify_account_lock(sts)
    return ensure_fast_healthcheck_tg(elbv2, "vpc-00000000")

if __name__ == "__main__":
    print(json.dumps(run_guard(), indent=2))
