# Topic: GuardDuty Multi-Feature Detector & Automated Finding Filter
# Keywords/Synonyms: guardduty, create-detector, create-filter, list-findings, get-findings
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [4]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "GuardDutyDetectorAndFilterControl",
            "Effect": "Allow",
            "Action": [
                "guardduty:CreateDetector",
                "guardduty:DeleteDetector",
                "guardduty:CreateFilter",
                "guardduty:DeleteFilter",
                "guardduty:ListFindings",
            ],
            "Resource": "*",
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account


def setup_guardduty_detector_and_filter(gd_client, filter_name, features=None):
    active_features = features or [
        {"Name": "S3_DATA_EVENTS", "Status": "ENABLED"},
        {"Name": "LAMBDA_NETWORK_LOGS", "Status": "ENABLED"},
        {"Name": "RDS_LOGIN_EVENTS", "Status": "ENABLED"},
    ]
    feature_names = {item["Name"] for item in active_features}
    if "EKS_RUNTIME_MONITORING" in feature_names and "RUNTIME_MONITORING" in feature_names:
        raise ValueError("Conflicting EKS_RUNTIME_MONITORING and RUNTIME_MONITORING features rejected")
    try:
        det_resp = gd_client.create_detector(
            Enable=True,
            FindingPublishingFrequency="FIFTEEN_MINUTES",
            Features=active_features,
            Tags={"Pillar": "DevSecOps"},
        )
        detector_id = det_resp["DetectorId"]
        flt_resp = gd_client.create_filter(
            DetectorId=detector_id,
            Name=filter_name,
            Description="Archive verified internal scanner port probes",
            Action="ARCHIVE",
            Rank=1,
            FindingCriteria={
                "Criterion": {
                    "type": {"Eq": ["Recon:EC2/Portscan"]},
                    "severity": {"Lt": [4]},
                }
            },
        )
        return {"DetectorId": detector_id, "FilterName": flt_resp["Name"]}
    except ClientError as exc:
        raise RuntimeError(f"GuardDuty setup failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(gd_client, detector_id, filter_name):
    try:
        gd_client.delete_filter(DetectorId=detector_id, FilterName=filter_name)
    except ClientError:
        pass
    try:
        gd_client.delete_detector(DetectorId=detector_id)
    except ClientError:
        pass
    return {"status": "DELETED", "DetectorId": detector_id}
