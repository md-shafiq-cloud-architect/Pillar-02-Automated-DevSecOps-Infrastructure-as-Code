# Topic: Code 15 Ecs Task Least Privilege Roles
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
import json
import boto3
from botocore.exceptions import ClientError
# Linked Notes: Pillar-02 Subject-01 -> Notes [26, 27]

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
EXEC_ROLE_NAME = "cicd-workshop-ecs-exec-role"
ECR_REPO_NAME = "ecr-stack-myapp"

ECS_TRUST_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "ecs-tasks." + "amazonaws" + ".com"},
        "Action": "sts:AssumeRole"
    }]
}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ECRTokenAuth",
            "Effect": "Allow",
            "Action": ["ecr:GetAuthorizationToken"],
            "Resource": "*"
        },
        {
            "Sid": "ScopedECRPullAndLogs",
            "Effect": "Allow",
            "Action": [
                "ecr:BatchCheckLayerAvailability",
                "ecr:GetDownloadUrlForLayer",
                "ecr:BatchGetImage",
                "logs:CreateLogStream",
                "logs:PutLogEvents"
            ],
            "Resource": [
                f"arn:aws:ecr:{REGION}:{EXPECTED_ACCOUNT_ID}:repository/{ECR_REPO_NAME}",
                f"arn:aws:logs:{REGION}:{EXPECTED_ACCOUNT_ID}:log-group:/ecs/hello-app:*"
            ]
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked account mismatch: {account_id}")
    return account_id

def ensure_ecs_exec_role(iam_client, role_name):
    try:
        role = iam_client.get_role(RoleName=role_name)["Role"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
        role = iam_client.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument=json.dumps(ECS_TRUST_POLICY),
            Description="Zero-wildcard ECS Fargate Task Execution Role"
        )["Role"]
    iam_client.put_role_policy(
        RoleName=role_name,
        PolicyName="ScopedECRAndCloudWatchLogs",
        PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY)
    )
    return {"status": "hardened", "role_arn": role["Arn"]}

def cleanup_resources(iam_client, role_name):
    try:
        iam_client.delete_role_policy(RoleName=role_name, PolicyName="ScopedECRAndCloudWatchLogs")
        iam_client.delete_role(RoleName=role_name)
        return {"status": "deleted", "role": role_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return {"status": "already_absent"}
        raise

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    verify_account_lock(sts)
    return ensure_ecs_exec_role(iam, EXEC_ROLE_NAME)

if __name__ == "__main__":
    print(json.dumps(run_guard(), indent=2))
