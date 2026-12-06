# Topic: Code 17 Prod Manual Approval Gate
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
import json
import boto3
from botocore.exceptions import ClientError
# Linked Notes: Pillar-02 Subject-01 -> Notes [4, 24, 25, 29, 30]

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
PIPELINE_NAME = "CICD_Pipeline"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "GatedProdApprovalAuthority",
            "Effect": "Allow",
            "Action": [
                "codepipeline:GetPipelineState",
                "codepipeline:PutApprovalResult"
            ],
            "Resource": f"arn:aws:codepipeline:{REGION}:{EXPECTED_ACCOUNT_ID}:{PIPELINE_NAME}/Deploy-Production/Approve-Deploy-Prod"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {account_id}")
    return account_id

def approve_production_gate(cp_client, pipeline_name, summary="Prod Deployment approved"):
    state = cp_client.get_pipeline_state(name=pipeline_name)
    for stage in state.get("stageStates", []):
        if stage.get("stageName") == "Deploy-Production":
            for action in stage.get("actionStates", []):
                if action.get("actionName") == "Approve-Deploy-Prod":
                    latest = action.get("latestExecution", {})
                    if latest.get("status") != "InProgress":
                        return {"status": "not_waiting", "current_status": latest.get("status")}
                    token = latest["token"]
                    resp = cp_client.put_approval_result(
                        pipelineName=pipeline_name,
                        stageName="Deploy-Production",
                        actionName="Approve-Deploy-Prod",
                        result={"summary": summary, "status": "Approved"},
                        token=token
                    )
                    return {"status": "approved", "approvedAt": str(resp["approvedAt"])}
    raise LookupError("Deploy-Production manual approval stage not found")

def cleanup_resources():
    return {"status": "clean", "note": "Stateless human-in-the-loop approval gate"}

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    cp = boto3.client("codepipeline", region_name=REGION)
    verify_account_lock(sts)
    return approve_production_gate(cp, PIPELINE_NAME)

if __name__ == "__main__":
    print(json.dumps(run_guard(), indent=2))
