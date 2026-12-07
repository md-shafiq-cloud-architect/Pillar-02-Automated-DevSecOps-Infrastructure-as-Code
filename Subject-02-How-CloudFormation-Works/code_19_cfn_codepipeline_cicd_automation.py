# Topic: CloudFormation CodePipeline CI/CD Deploy Action & Artifact Guard
# Keywords/Synonyms: codepipeline, replace-on-failure, change-set-replace, manual-approval, fn-getparam
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 172, 173, 174, 175, 176, 177, 178]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["codepipeline:GetPipeline", "codepipeline:GetPipelineState"],
            "Resource": f"arn:aws:codepipeline:*:{EXPECTED_ACCOUNT_ID}:*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account verification failed")
    return True

def audit_pipeline_cfn_stages(pipeline_name, cp_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cp = cp_client or boto3.client("codepipeline")
    pipeline = cp.get_pipeline(name=pipeline_name)["pipeline"]
    has_manual_approval = False
    cfn_modes = []
    for stage in pipeline.get("stages", []):
        for action in stage.get("actions", []):
            atype = action.get("actionTypeId", {})
            if atype.get("category") == "Approval" and atype.get("provider") == "Manual":
                has_manual_approval = True
            if atype.get("category") == "Deploy" and atype.get("provider") == "CloudFormation":
                mode = action.get("configuration", {}).get("ActionMode", "")
                cfn_modes.append(mode)
    if "CHANGE_SET_EXECUTE" in cfn_modes and not has_manual_approval:
        raise ValueError("CICD_GUARD: CHANGE_SET_EXECUTE in prod pipeline requires Manual Approval stage.")
    return {"pipeline": pipeline_name, "cfn_action_modes": cfn_modes, "manual_approval": has_manual_approval}

def cleanup_resources(pipeline_name, cp_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cp = cp_client or boto3.client("codepipeline")
    try:
        cp.get_pipeline_state(name=pipeline_name)
        return {"cleanup": "PIPELINE_READ_ONLY_VERIFIED", "pipeline": pipeline_name}
    except ClientError:
        return {"cleanup": "PIPELINE_NOT_FOUND"}
