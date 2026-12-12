# Topic: CloudFormation Interface VPC Endpoint (PrivateLink) & Response Bucket Policy
# Keywords/Synonyms: ec2, create-vpc-endpoint, privatelink, fips, custom-resource-bucket
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [38, 41]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudFormationPrivateLinkEndpointControl",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVpcEndpoint",
                "ec2:DeleteVpcEndpoints",
                "ec2:DescribeVpcEndpoints",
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

def create_cfn_interface_endpoint(ec2_client, vpc_id, subnet_ids, sg_ids, region="us-west-2", use_fips=True):
    if not vpc_id.startswith("vpc-") or not subnet_ids or not sg_ids:
        raise ValueError("Valid VPC ID, Subnet IDs, and Port-443 Security Group IDs are required")
    compact_region = region.replace("-", "")
    custom_res_bucket = f"arn:aws:s3:::cloudformation-custom-resource-response-{compact_region}/*"
    wait_cond_bucket = f"arn:aws:s3:::cloudformation-waitcondition-{region}/*"
    ep_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": ["cloudformation:*"],
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}},
            },
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:PutObject",
                "Resource": [custom_res_bucket, wait_cond_bucket],
            },
        ],
    }
    svc_suffix = "cloudformation-fips" if use_fips else "cloudformation"
    service_name = f"com.amazonaws.{region}.{svc_suffix}"
    try:
        resp = ec2_client.create_vpc_endpoint(
            VpcEndpointType="Interface",
            VpcId=vpc_id,
            ServiceName=service_name,
            SubnetIds=subnet_ids,
            SecurityGroupIds=sg_ids,
            PrivateDnsEnabled=True,
            PolicyDocument=json.dumps(ep_policy),
        )
        return {"VpcEndpointId": resp["VpcEndpoint"]["VpcEndpointId"], "ServiceName": service_name}
    except ClientError as exc:
        raise RuntimeError(f"Interface VPC Endpoint creation failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ec2_client, vpc_endpoint_id):
    try:
        ec2_client.delete_vpc_endpoints(VpcEndpointIds=[vpc_endpoint_id])
    except ClientError:
        pass
    return {"status": "DELETED_VPC_ENDPOINT", "VpcEndpointId": vpc_endpoint_id}
