# Topic: AWS CodeConnections GitHub Source Guard
# Keywords/Synonyms: AWS CodeConnections, GitHub Source, CI/CD Source Vault, CodePipeline Source
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
# Linked Notes: Pillar-02 Subject-01 -> Notes [11, 12, 13, 14, 19]

import os, json, boto3
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "")
CONN_NAME = os.getenv("CODECONNECTION_NAME", "cicd-workshop-github-conn")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["sts:GetCallerIdentity", "codeconnections:ListConnections", "codeconnections:CreateConnection", "codeconnections:DeleteConnection"], "Resource": "*"}]
}

def verify_account_lock(sts):
    acct = sts.get_caller_identity()["Account"]
    if EXPECTED_ACCT and acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct}")
    return acct

def ensure_github_connection(cc, name):
    for page in cc.get_paginator("list_connections").paginate(ProviderTypeFilter="GitHub"):
        for c in page.get("Connections", []):
            if c["ConnectionName"] == name:
                return {"arn": c["ConnectionArn"], "status": c["ConnectionStatus"], "created": False}
    arn = cc.create_connection(ProviderType="GitHub", ConnectionName=name)["ConnectionArn"]
    return {"arn": arn, "status": "PENDING", "created": True}

def cleanup_resources(cc, conn_arn):
    try:
        cc.delete_connection(ConnectionArn=conn_arn)
        return {"deleted": True}
    except ClientError as exc:
        return {"deleted": False, "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    sts = boto3.client("sts", region_name=REGION)
    cc = boto3.client("codeconnections", region_name=REGION)
    acct = verify_account_lock(sts)
    print(json.dumps({"account": acct, "connection": ensure_github_connection(cc, CONN_NAME)}))
