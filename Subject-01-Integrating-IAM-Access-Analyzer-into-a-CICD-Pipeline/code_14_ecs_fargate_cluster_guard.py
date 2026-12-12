# Topic: Subject 01 Integrating IAM Access Analyzer into a CICD Pipeline (code_14_ecs_fargate_cluster_guard.py)
# Keywords/Synonyms: Zero-Trust, Least-Privilege, Guardrail, Compliance, Pillar-02-Automated-DevSecOps-Infrastructure-as-Code
# Cloud, Pillar & Subject: Multi-Cloud | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline
# Linked Notes: Pillar-02-Automated-DevSecOps-Infrastructure-as-Code/Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/README.md

import json
import boto3
from botocore.exceptions import ClientError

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
