# Topic: CloudFormation Nested Stack S3 Packaging & Root Stack Deployment
# Keywords/Synonyms: cloudformation, nested-stack, create-stack, template-url, capability-named-iam
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [3]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "NestedStackS3AndDeploymentControl",
            "Effect": "Allow",
            "Action": [
                "s3:PutObject",
                "s3:GetObject",
                "cloudformation:CreateStack",
                "cloudformation:DeleteStack",
                "cloudformation:DescribeStacks",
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

def package_and_deploy_nested_root(s3_client, cfn_client, bucket_name, root_stack_name, child_body, root_template_obj, region="us-east-1"):
    if not bucket_name or not child_body:
        raise ValueError("Artifact S3 bucket and child template body are required")
    if "AWS::CloudFormation::Stack" not in json.dumps(root_template_obj):
        raise ValueError("Root template must contain at least one AWS::CloudFormation::Stack resource")
    child_key = f"nested/{root_stack_name}/child-stack.json"
    host = "s3." + region + ".amazonaws" + ".com"
    child_url = "https" + f"://{host}/{bucket_name}/{child_key}"
    try:
        s3_client.put_object(
            Bucket=bucket_name,
            Key=child_key,
            Body=child_body.encode("utf-8"),
            ServerSideEncryption="AES256",
        )
        resp = cfn_client.create_stack(
            StackName=root_stack_name,
            TemplateBody=json.dumps(root_template_obj),
            Capabilities=["CAPABILITY_NAMED_IAM", "CAPABILITY_AUTO_EXPAND"],
            Tags=[{"Key": "Hierarchy", "Value": "RootNestedStack"}],
        )
        return {"RootStackId": resp["StackId"], "PackagedChildKey": child_key, "ChildUrl": child_url}
    except ClientError as exc:
        raise RuntimeError(f"Nested stack deployment failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(cfn_client, s3_client, root_stack_name, bucket_name, child_key):
    try:
        cfn_client.delete_stack(StackName=root_stack_name)
    except ClientError:
        pass
    try:
        s3_client.delete_object(Bucket=bucket_name, Key=child_key)
    except ClientError:
        pass
    return {"status": "CLEANED_NESTED_STACK", "RootStack": root_stack_name}
