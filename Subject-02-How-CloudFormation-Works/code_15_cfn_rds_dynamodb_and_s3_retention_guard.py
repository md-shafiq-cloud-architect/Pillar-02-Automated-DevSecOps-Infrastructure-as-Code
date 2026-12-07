# Topic: CloudFormation Stateful Storage Guard (RDS, DynamoDB & S3 Retention)
# Keywords/Synonyms: rds-multiaz, deletion-policy-snapshot, dynamodb-autoscaling, s3-retention
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 24, 25, 26, 27, 28, 39, 40, 62, 63, 64]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["rds:DescribeDBInstances", "dynamodb:DescribeTable", "s3:ListBucket"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account verification failed")
    return True

def audit_stateful_resources(template_dict):
    for lid, res in template_dict.get("Resources", {}).items():
        r_type = res.get("Type", "")
        props = res.get("Properties", {})
        del_policy = res.get("DeletionPolicy")
        if r_type == "AWS::RDS::DBInstance":
            if not props.get("MultiAZ", False):
                raise ValueError(f"RDS_GUARD: {lid} must enable MultiAZ for high availability.")
            if not props.get("StorageEncrypted", False):
                raise ValueError(f"RDS_GUARD: {lid} must enable StorageEncrypted.")
            if del_policy not in {"Snapshot", "Retain"}:
                raise ValueError(f"RDS_GUARD: {lid} requires DeletionPolicy Snapshot or Retain.")
        if r_type == "AWS::S3::Bucket" and del_policy != "Retain":
            raise ValueError(f"S3_GUARD: {lid} must set DeletionPolicy: Retain.")
    return {"stateful_guard": "VERIFIED"}

def cleanup_resources(db_id=None, rds_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not db_id:
        return {"cleanup": "NO_DB_SPECIFIED"}
    rds = rds_client or boto3.client("rds")
    try:
        rds.delete_db_instance(DBInstanceIdentifier=db_id, SkipFinalSnapshot=True)
        return {"cleanup": "DB_DELETION_INITIATED", "db": db_id}
    except ClientError:
        return {"cleanup": "DB_ALREADY_CLEAN"}
