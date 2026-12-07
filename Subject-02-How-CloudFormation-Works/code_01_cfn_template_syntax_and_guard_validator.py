# Topic: CloudFormation Template Syntax & Guard Policy Validator
# Keywords/Synonyms: validate-template, cfn-guard, intrinsic-functions, syntax-audit, cloudformation
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [1, 4, 5, 8, 9, 15, 21, 22, 23]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["cloudformation:ValidateTemplate", "sts:GetCallerIdentity"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Rogue Account {account_id} != {EXPECTED_ACCOUNT_ID}")
    return True

def enforce_guard_compliance(template_dict):
    resources = template_dict.get("Resources", {})
    if not resources:
        raise ValueError("CRITICAL: CloudFormation template must contain at least one Resource.")
    for logical_id, res in resources.items():
        if res.get("Type") == "AWS::S3::Bucket":
            props = res.get("Properties", {})
            pab = props.get("PublicAccessBlockConfiguration", {})
            if not all([pab.get("BlockPublicAcls"), pab.get("BlockPublicPolicy"),
                        pab.get("IgnorePublicAcls"), pab.get("RestrictPublicBuckets")]):
                raise ValueError(f"GUARD_FAIL: {logical_id} lacks full S3 PublicAccessBlock.")
            if "BucketEncryption" not in props:
                raise ValueError(f"GUARD_FAIL: {logical_id} lacks mandatory BucketEncryption.")
    return True

def validate_cfn_template(template_body, cfn_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cfn = cfn_client or boto3.client("cloudformation")
    parsed = json.loads(template_body)
    enforce_guard_compliance(parsed)
    try:
        resp = cfn.validate_template(TemplateBody=template_body)
        return {"status": "VERIFIED", "parameters": resp.get("Parameters", [])}
    except ClientError as exc:
        raise RuntimeError(f"Template validation failed: {exc.response['Error']['Message']}")

def cleanup_resources(bucket_name=None, s3_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not bucket_name:
        return {"cleanup": "NO_TEMP_BUCKET"}
    s3 = s3_client or boto3.client("s3")
    try:
        paginator = s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket_name):
            objs = [{"Key": obj["Key"]} for obj in page.get("Contents", [])]
            if objs:
                s3.delete_objects(Bucket=bucket_name, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket_name)
        return {"cleanup": "DELETED_TEMP_BUCKET", "bucket": bucket_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return {"cleanup": "ALREADY_CLEAN"}
        raise
