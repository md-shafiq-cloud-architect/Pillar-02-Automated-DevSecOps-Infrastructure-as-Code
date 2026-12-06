# Topic: Code 12 Codepipeline Ci Orchestrator
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
import json
import boto3
from botocore.exceptions import ClientError
# Linked Notes: Pillar-02 Subject-01 -> Notes [3, 16, 17, 19, 20, 23, 28]

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
PIPELINE_NAME = "CICD_Pipeline"
ARTIFACT_BUCKET = f"cicd-workshop-artifacts-{EXPECTED_ACCOUNT_ID}-{REGION}"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CodePipelineCIOrchestration",
            "Effect": "Allow",
            "Action": [
                "codepipeline:CreatePipeline",
                "codepipeline:GetPipeline",
                "codepipeline:DeletePipeline",
                "iam:PassRole"
            ],
            "Resource": f"arn:aws:codepipeline:{REGION}:{EXPECTED_ACCOUNT_ID}:{PIPELINE_NAME}"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked account mismatch: {account_id}")
    return account_id

def ensure_ci_pipeline(cp_client, pipeline_role_arn):
    try:
        existing = cp_client.get_pipeline(name=PIPELINE_NAME)
        return {"status": "exists", "name": existing["pipeline"]["name"]}
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "PipelineNotFoundException":
            raise
    definition = {
        "name": PIPELINE_NAME,
        "roleArn": pipeline_role_arn,
        "artifactStore": {"type": "S3", "location": ARTIFACT_BUCKET},
        "stages": [
            {
                "name": "Source",
                "actions": [{
                    "name": "GitHubSource",
                    "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "CodeStarSourceConnection", "version": "1"},
                    "configuration": {"FullRepositoryId": "md-shafiq-cloud-architect/cicd-workshop", "BranchName": "main"},
                    "outputArtifacts": [{"name": "SourceOutput"}]
                }]
            },
            {
                "name": "Code-Quality-Testing",
                "actions": [{
                    "name": "UnitTesting",
                    "actionTypeId": {"category": "Build", "owner": "AWS", "provider": "CodeBuild", "version": "1"},
                    "configuration": {"ProjectName": "cicd-workshop-unit-test-runner"},
                    "inputArtifacts": [{"name": "SourceOutput"}],
                    "outputArtifacts": [{"name": "UnitTestOutput"}]
                }]
            }
        ]
    }
    resp = cp_client.create_pipeline(pipeline=definition)
    return {"status": "created", "name": resp["pipeline"]["name"]}

def cleanup_resources(cp_client):
    cp_client.delete_pipeline(name=PIPELINE_NAME)
    return {"status": "deleted", "pipeline": PIPELINE_NAME}

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    cp = boto3.client("codepipeline", region_name=REGION)
    acct = verify_account_lock(sts)
    role_arn = f"arn:aws:iam::{acct}:role/service-role/codepipeline-service-role"
    return ensure_ci_pipeline(cp, role_arn)

if __name__ == "__main__":
    print(json.dumps(run_guard(), indent=2))
