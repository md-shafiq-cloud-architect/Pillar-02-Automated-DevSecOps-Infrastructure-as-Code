# Topic: Code 01 Verify Cdk Bootstrap Guard
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
import json
import boto3
from botocore.exceptions import ClientError
# Linked Notes: Pillar-02 Subject-01 -> Notes [1, 18, 19]

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
GITHUB_USER = "md-shafiq-cloud-architect"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
BOOTSTRAP_STACK_NAME = "CDKToolkit"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VerifyCDKBootstrapReadOnly",
            "Effect": "Allow",
            "Action": [
                "cloudformation:DescribeStacks",
                "ssm:GetParameter",
                "sts:GetCallerIdentity"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    identity = sts_client.get_caller_identity()
    account_id = identity.get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock mismatch: {account_id}")
    return account_id

def verify_cdk_bootstrap(cfn_client, ssm_client):
    try:
        resp = cfn_client.describe_stacks(StackName=BOOTSTRAP_STACK_NAME)
        stacks = resp.get("Stacks", [])
        if not stacks or stacks[0].get("StackStatus") not in ("CREATE_COMPLETE", "UPDATE_COMPLETE"):
            raise RuntimeError("CDKToolkit stack is not in a healthy state.")
        param = ssm_client.get_parameter(Name="/cdk-bootstrap/hnb659fds/version")
        version = int(param["Parameter"]["Value"])
        if version < 14:
            raise ValueError(f"Outdated CDK bootstrap version: {version}")
        return {"stack_status": stacks[0]["StackStatus"], "bootstrap_version": version}
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        raise RuntimeError(f"Bootstrap check failed [{code}]: {exc}") from exc

def cleanup_resources():
    # Read-only guard; no transient resources created to tear down
    return {"status": "clean", "deleted_resources": []}

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    cfn = boto3.client("cloudformation", region_name=REGION)
    ssm = boto3.client("ssm", region_name=REGION)
    acct = verify_account_lock(sts)
    result = verify_cdk_bootstrap(cfn, ssm)
    return {"account": acct, "owner": OWNER, "github": GITHUB_USER, **result}

if __name__ == "__main__":
    print(json.dumps(run_guard(), indent=2))
