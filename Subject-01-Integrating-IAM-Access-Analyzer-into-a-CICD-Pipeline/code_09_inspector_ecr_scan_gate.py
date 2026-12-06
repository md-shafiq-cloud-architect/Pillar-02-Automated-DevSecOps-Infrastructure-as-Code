# Topic: Code 09 Inspector Ecr Scan Gate
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
import json
import boto3
from botocore.exceptions import ClientError
# Linked Notes: Pillar-02 Subject-01 -> Notes [22, 23]

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
ECR_REPO_NAME = "ecr-stack-myapp"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "InspectorAndECRScanGate",
            "Effect": "Allow",
            "Action": [
                "inspector2:Enable",
                "inspector2:BatchGetAccountStatus",
                "inspector2:ListFindings",
                "ecr:DescribeImageScanFindings"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {account_id}")
    return account_id

def enforce_ecr_cve_gate(inspector_client, ecr_client, repo_name, image_tag="latest"):
    inspector_client.enable(resourceTypes=["ECR"])
    findings_resp = ecr_client.describe_image_scan_findings(
        repositoryName=repo_name,
        imageId={"imageTag": image_tag}
    )
    counts = findings_resp.get("imageScanFindings", {}).get("findingSeverityCounts", {})
    critical = counts.get("CRITICAL", 0)
    high = counts.get("HIGH", 0)
    if critical > 0 or high > 0:
        raise RuntimeError(f"CVE Gate Blocked Deployment: CRITICAL={critical}, HIGH={high}")
    return {"gate": "PASSED", "repository": repo_name, "tag": image_tag, "counts": counts}

def cleanup_resources():
    return {"status": "clean", "note": "Continuous Inspector ECR scanning remains active"}

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    inspector = boto3.client("inspector2", region_name=REGION)
    ecr = boto3.client("ecr", region_name=REGION)
    verify_account_lock(sts)
    return enforce_ecr_cve_gate(inspector, ecr, ECR_REPO_NAME)

if __name__ == "__main__":
    print(json.dumps(run_guard(), indent=2))
