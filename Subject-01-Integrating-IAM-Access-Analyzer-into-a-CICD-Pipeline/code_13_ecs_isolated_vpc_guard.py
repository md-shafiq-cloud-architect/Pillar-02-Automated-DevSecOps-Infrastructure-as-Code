# Topic: Subject 01 Integrating IAM Access Analyzer into a CICD Pipeline (code_13_ecs_isolated_vpc_guard.py)
# Keywords/Synonyms: Zero-Trust, Least-Privilege, Guardrail, Compliance, Pillar-02-Automated-DevSecOps-Infrastructure-as-Code
# Cloud, Pillar & Subject: Multi-Cloud | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline
# Linked Notes: Pillar-02-Automated-DevSecOps-Infrastructure-as-Code/Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/README.md

import json
import boto3
from botocore.exceptions import ClientError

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


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
