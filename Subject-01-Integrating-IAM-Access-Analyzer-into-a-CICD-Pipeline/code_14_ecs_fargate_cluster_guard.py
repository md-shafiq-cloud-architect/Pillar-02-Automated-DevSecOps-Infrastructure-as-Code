# Topic: Code 14 Ecs Fargate Cluster Guard
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
import json
import boto3
from botocore.exceptions import ClientError
# Linked Notes: Pillar-02 Subject-01 -> Notes [3, 6, 7, 26, 27]

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
CLUSTER_NAME = "cicd-workshop-fargate-cluster"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ECSFargateClusterGuard",
            "Effect": "Allow",
            "Action": [
                "ecs:CreateCluster",
                "ecs:DescribeClusters",
                "ecs:DeleteCluster"
            ],
            "Resource": f"arn:aws:ecs:{REGION}:{EXPECTED_ACCOUNT_ID}:cluster/{CLUSTER_NAME}"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked account mismatch: {account_id}")
    return account_id

def ensure_fargate_cluster(ecs_client, cluster_name):
    desc = ecs_client.describe_clusters(clusters=[cluster_name]).get("clusters", [])
    active = [c for c in desc if c.get("status") == "ACTIVE"]
    if active:
        return {"status": "exists", "cluster_arn": active[0]["clusterArn"]}
    resp = ecs_client.create_cluster(
        clusterName=cluster_name,
        capacityProviders=["FARGATE", "FARGATE_SPOT"],
        defaultCapacityProviderStrategy=[{"capacityProvider": "FARGATE", "weight": 1}],
        settings=[{"name": "containerInsights", "value": "enabled"}]
    )
    return {"status": "created", "cluster_arn": resp["cluster"]["clusterArn"]}

def cleanup_resources(ecs_client, cluster_name):
    try:
        resp = ecs_client.delete_cluster(cluster=cluster_name)
        return {"status": "deleted", "cluster_arn": resp["cluster"]["clusterArn"]}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFoundException":
            return {"status": "already_absent"}
        raise

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    ecs = boto3.client("ecs", region_name=REGION)
    verify_account_lock(sts)
    return ensure_fargate_cluster(ecs, CLUSTER_NAME)

if __name__ == "__main__":
    print(json.dumps(run_guard(), indent=2))
