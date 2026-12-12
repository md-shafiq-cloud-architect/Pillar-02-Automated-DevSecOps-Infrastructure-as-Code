# Topic: CloudFormation SSM-Secure Dynamic Reference & Rollback Version Guard
# Keywords/Synonyms: cloudformation, ssm-secure, parameter-store, dynamic-reference, rollback
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [5]

import os
import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SsmSecureParameterMetadataAudit",
            "Effect": "Allow",
            "Action": ["ssm:GetParameterHistory", "ssm:DescribeParameters"],
            "Resource": f"arn:aws:ssm:*:{EXPECTED_ACCOUNT_ID}:parameter/*",
        }
    ],
}
SUPPORTED_SSM_SECURE_TYPES = {
    "AWS::DirectoryService::MicrosoftAD",
    "AWS::DirectoryService::SimpleAD",
    "AWS::ElastiCache::ReplicationGroup",
    "AWS::IAM::User",
    "AWS::KinesisFirehose::DeliveryStream",
    "AWS::OpsWorks::App",
    "AWS::OpsWorks::Stack",
    "AWS::RDS::DBCluster",
    "AWS::RDS::DBInstance",
    "AWS::Redshift::Cluster",
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account

def validate_ssm_secure_usage(resource_type, param_name, version=None):
    if resource_type not in SUPPORTED_SSM_SECURE_TYPES:
        raise ValueError(f"Resource type {resource_type} does not support ssm-secure dynamic references")
    if param_name.startswith("arn:"):
        raise ValueError("Cross-account ARNs are unsupported by ssm-secure; use local parameter name")
    if not re.fullmatch(r"[a-zA-Z0-9_.\-/]+", param_name):
        raise ValueError("SSM parameter name contains invalid characters")
    if version is not None and (not isinstance(version, int) or version < 1):
        raise ValueError("SSM parameter version must be a positive integer")
    ref = f"{{{{resolve:ssm-secure:{param_name}:{version}}}}}" if version else f"{{{{resolve:ssm-secure:{param_name}}}}}"
    return {"DynamicReference": ref, "ResourceType": resource_type, "RollbackSafeLatest": version is None}

def cleanup_resources(ssm_client=None, temp_param_name=None):
    if ssm_client and temp_param_name:
        try:
            ssm_client.delete_parameter(Name=temp_param_name)
        except ClientError:
            pass
    return {"status": "CLEANED_SSM_GUARD", "Parameter": temp_param_name}
