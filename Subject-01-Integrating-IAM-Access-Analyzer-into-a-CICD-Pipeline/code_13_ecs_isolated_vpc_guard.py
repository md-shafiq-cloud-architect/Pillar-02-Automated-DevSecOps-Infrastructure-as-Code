# Topic: Code 13 Ecs Isolated Vpc Guard
# Cloud, Pillar & Subject: AWS | Pillar-02 Automated DevSecOps & IaC | Subject-01 CI/CD IAM Access Analyzer
import json
import boto3
from botocore.exceptions import ClientError
# Linked Notes: Pillar-02 Subject-01 -> Notes [27, 29]

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
VPC_CIDR = "10.20.0.0/16"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ECSIsolatedVPCControl",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVpc",
                "ec2:DescribeVpcs",
                "ec2:ModifyVpcAttribute",
                "ec2:CreateTags",
                "ec2:DeleteVpc"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock mismatch: {account_id}")
    return account_id

def ensure_isolated_vpc(ec2_client, env_tag="TestEnvStack"):
    filters = [{"Name": "tag:Name", "Values": [env_tag]}, {"Name": "cidr-block-association.cidr-block", "Values": [VPC_CIDR]}]
    existing = ec2_client.describe_vpcs(Filters=filters).get("Vpcs", [])
    if existing:
        return {"status": "exists", "vpc_id": existing[0]["VpcId"]}
    vpc = ec2_client.create_vpc(CidrBlock=VPC_CIDR)["Vpc"]
    vpc_id = vpc["VpcId"]
    waiter = ec2_client.get_waiter("vpc_available")
    waiter.wait(VpcIds=[vpc_id])
    ec2_client.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    ec2_client.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2_client.create_tags(Resources=[vpc_id], Tags=[{"Key": "Name", "Value": env_tag}])
    return {"status": "created", "vpc_id": vpc_id, "cidr": VPC_CIDR}

def cleanup_resources(ec2_client, vpc_id):
    try:
        ec2_client.delete_vpc(VpcId=vpc_id)
        return {"status": "deleted", "vpc_id": vpc_id}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcID.NotFound":
            return {"status": "already_absent"}
        raise

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    ec2 = boto3.client("ec2", region_name=REGION)
    verify_account_lock(sts)
    return ensure_isolated_vpc(ec2)

if __name__ == "__main__":
    print(json.dumps(run_guard(), indent=2))
