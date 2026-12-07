# Topic: CloudFormation Git Sync & CodeConnections Governance (Nov 2026 Update)
# Keywords/Synonyms: git-sync, codeconnections, gitlab-self-managed, pr-comment, deployment-file
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189]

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
                "codeconnections:GetConnection",
                "codestar-connections:GetConnection",
                "cloudformation:DescribeStackEvents"
            ],
            "Resource": f"arn:aws:*:*:{EXPECTED_ACCOUNT_ID}:*"
        }
    ]
}
SUPPORTED_PROVIDERS = {"GitHub", "GitHubEnterpriseServer", "GitLab", "GitLabSelfManaged", "Bitbucket"}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue Account ID")
    return True

def validate_git_sync_connection(connection_arn, deployment_file_path, cc_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not deployment_file_path.endswith((".yaml", ".yml", ".json")):
        raise ValueError("GIT_SYNC_GUARD: Deployment file must be valid YAML or JSON.")
    cc = cc_client or boto3.client("codeconnections")
    conn = cc.get_connection(ConnectionArn=connection_arn)["Connection"]
    provider = conn.get("ProviderType")
    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError(f"GIT_SYNC_GUARD: Unsupported Git provider {provider}.")
    if conn.get("ConnectionStatus") != "AVAILABLE":
        raise RuntimeError(f"GIT_SYNC_GUARD: Connection status is {conn.get('ConnectionStatus')}, expected AVAILABLE.")
    return {"provider": provider, "status": "AVAILABLE", "deployment_file": deployment_file_path}

def cleanup_resources(connection_arn=None, cc_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not connection_arn:
        return {"cleanup": "NO_CONNECTION_SPECIFIED"}
    cc = cc_client or boto3.client("codeconnections")
    try:
        status = cc.get_connection(ConnectionArn=connection_arn)["Connection"]["ConnectionStatus"]
        return {"cleanup": "CONNECTION_AUDITED", "status": status}
    except ClientError:
        return {"cleanup": "CONNECTION_NOT_FOUND"}
