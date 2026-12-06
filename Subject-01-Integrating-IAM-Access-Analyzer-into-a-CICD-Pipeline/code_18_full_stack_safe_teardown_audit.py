# Topic: Code 18 Full Stack Safe Teardown Audit
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
import json
import boto3
from botocore.exceptions import ClientError
# Linked Notes: Pillar-02 Subject-01 -> Notes [2, 31]

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
ECR_REPO_NAME = "ecr-stack-myapp"
STACKS_REVERSE_ORDER = ["PipelineStack", "ProdEnvStack", "TestEnvStack", "EcrStack"]

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SafeTeardownAndBillingAudit",
            "Effect": "Allow",
            "Action": [
                "ecr:ListImages",
                "ecr:BatchDeleteImage",
                "cloudformation:DeleteStack",
                "cloudformation:ListStacks",
                "ec2:DescribeNatGateways",
                "elasticloadbalancing:DescribeLoadBalancers"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked account mismatch: {account_id}")
    return account_id

def purge_ecr_images(ecr_client, repo_name):
    try:
        paginator = ecr_client.get_paginator("list_images")
        deleted = 0
        for page in paginator.paginate(repositoryName=repo_name):
            ids = page.get("imageIds", [])
            if ids:
                ecr_client.batch_delete_image(repositoryName=repo_name, imageIds=ids)
                deleted += len(ids)
        return deleted
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "RepositoryNotFoundException":
            return 0
        raise

def cleanup_resources(ecr_client, cfn_client, ec2_client, elbv2_client):
    purged = purge_ecr_images(ecr_client, ECR_REPO_NAME)
    for stack in STACKS_REVERSE_ORDER:
        cfn_client.delete_stack(StackName=stack)
    nats = ec2_client.describe_nat_gateways(
        Filters=[{"Name": "state", "Values": ["available", "pending"]}]
    ).get("NatGateways", [])
    albs = elbv2_client.describe_load_balancers().get("LoadBalancers", [])
    return {
        "purged_ecr_images": purged,
        "deleted_stacks": STACKS_REVERSE_ORDER,
        "remaining_nat_gateways": len(nats),
        "remaining_load_balancers": len(albs)
    }

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    ecr = boto3.client("ecr", region_name=REGION)
    cfn = boto3.client("cloudformation", region_name=REGION)
    ec2 = boto3.client("ec2", region_name=REGION)
    elbv2 = boto3.client("elbv2", region_name=REGION)
    verify_account_lock(sts)
    return cleanup_resources(ecr, cfn, ec2, elbv2)

if __name__ == "__main__":
    print(json.dumps(run_guard(), indent=2))
