# Topic: CloudFormation ECS Blue/Green Deployment & CodeDeploy Hook Guard
# Keywords/Synonyms: ecs-blue-green, codedeploy-hook, canary-deployment, zero-downtime, traffic-shifting
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-Infrastructure-as-Code | Subject-02-How-CloudFormation-Works
# Linked Notes: Subject-02 -> Notes [4, 167, 168, 169, 170, 171]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["codedeploy:GetDeployment", "codedeploy:StopDeployment", "ecs:DescribeServices"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account validation failed")
    return True

def validate_ecs_blue_green_template(template_dict):
    transforms = template_dict.get("Transform", [])
    if isinstance(transforms, str):
        transforms = [transforms]
    if "AWS::CodeDeployBlueGreen" not in transforms:
        raise ValueError("BG_GUARD: Template missing AWS::CodeDeployBlueGreen transform.")
    hooks = template_dict.get("Hooks", {})
    bg_hooks = [h for h in hooks.values() if h.get("Type") == "AWS::CodeDeploy::BlueGreen"]
    if not bg_hooks:
        raise ValueError("BG_GUARD: Missing AWS::CodeDeploy::BlueGreen hook configuration.")
    routing = bg_hooks[0].get("Properties", {}).get("TrafficRoutingConfig", {})
    if routing.get("Type") not in {"TimeBasedCanary", "TimeBasedLinear", "AllAtOnce"}:
        raise ValueError("BG_GUARD: Invalid TrafficRoutingConfig Type.")
    return {"blue_green_verified": True, "routing_type": routing.get("Type")}

def cleanup_resources(deployment_id=None, cd_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not deployment_id:
        return {"cleanup": "NO_ACTIVE_DEPLOYMENT"}
    cd = cd_client or boto3.client("codedeploy")
    try:
        cd.stop_deployment(DeploymentId=deployment_id, AutoRollbackEnabled=True)
        return {"cleanup": "DEPLOYMENT_ROLLED_BACK", "deployment_id": deployment_id}
    except ClientError:
        return {"cleanup": "DEPLOYMENT_ALREADY_STOPPED"}
