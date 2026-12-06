# Topic: GitHub PR & Main Branch Protection Rule Guard
# Keywords/Synonyms: Pull Request Approval, Branch Protection, CodeStarSourceConnection, Main Branch Guard
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
# Linked Notes: Pillar-02 Subject-01 -> Notes [15]

import os, json, boto3
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "")
PIPELINE_NAME = os.getenv("CICD_PIPELINE_NAME", "CICD_Pipeline")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["sts:GetCallerIdentity", "codepipeline:GetPipeline"], "Resource": "*"}]
}

def verify_account_lock(sts):
    acct = sts.get_caller_identity()["Account"]
    if EXPECTED_ACCT and acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct}")
    return acct

def audit_source_branch_lock(cp, pipeline_name, required_branch="main"):
    try:
        stages = cp.get_pipeline(name=pipeline_name)["pipeline"]["stages"]
        src_cfg = stages[0]["actions"][0]["configuration"]
        branch = src_cfg.get("BranchName", "")
        return {"pipeline": pipeline_name, "branch": branch, "main_locked": branch == required_branch}
    except ClientError as exc:
        return {"pipeline": pipeline_name, "error": exc.response["Error"]["Code"]}

def cleanup_resources():
    return {"stateless": True, "cleaned": 0}

if __name__ == "__main__":
    sts = boto3.client("sts", region_name=REGION)
    cp = boto3.client("codepipeline", region_name=REGION)
    acct = verify_account_lock(sts)
    print(json.dumps({"account": acct, "branchAudit": audit_source_branch_lock(cp, PIPELINE_NAME)}))
