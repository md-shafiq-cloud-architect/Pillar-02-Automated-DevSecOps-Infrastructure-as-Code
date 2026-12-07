# Topic: CloudFormation EC2 cfn-init Bootstrap, Auto Scaling & ALB Guard
# Keywords/Synonyms: cfn-init, cfn-signal, autoscaling-rolling-update, alb-security-group, efs-mount
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 29, 30, 31, 32, 37, 45, 51, 52, 53, 54, 65]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["autoscaling:DescribeAutoScalingGroups", "elasticloadbalancing:DescribeLoadBalancers"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue Account ID")
    return True

def audit_asg_and_bootstrap_safety(template_dict):
    resources = template_dict.get("Resources", {})
    for lid, res in resources.items():
        r_type = res.get("Type", "")
        if r_type == "AWS::AutoScaling::AutoScalingGroup":
            cp = res.get("CreationPolicy", {}).get("ResourceSignal", {})
            if not cp.get("Timeout"):
                raise ValueError(f"ASG_GUARD: {lid} missing CreationPolicy ResourceSignal Timeout.")
            up = res.get("UpdatePolicy", {}).get("AutoScalingRollingUpdate", {})
            if not up:
                raise ValueError(f"ASG_GUARD: {lid} missing AutoScalingRollingUpdate policy.")
        if r_type == "AWS::EC2::SecurityGroup":
            for rule in res.get("Properties", {}).get("SecurityGroupIngress", []):
                if rule.get("CidrIp") == "0.0.0.0/0" and rule.get("FromPort") == 22:
                    raise ValueError(f"NET_GUARD: {lid} exposes SSH port 22 to 0.0.0.0/0.")
    return {"asg_bootstrap_audit": "PASSED"}

def cleanup_resources(asg_name=None, asg_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not asg_name:
        return {"cleanup": "NO_ASG_SPECIFIED"}
    asg = asg_client or boto3.client("autoscaling")
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=asg_name, ForceDelete=True)
        return {"cleanup": "ASG_DELETED", "asg": asg_name}
    except ClientError:
        return {"cleanup": "ASG_ALREADY_CLEAN"}
