# Topic: CloudFormation Policy-as-Code Guard Rule Evaluator & Generator
# Keywords/Synonyms: cfn-guard, policy-as-code, s3-encryption, security-group, compliance
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-04-AWS-CloudFormation-Best-Practices
# Linked Notes: Subject-04 -> Notes [7, 20]

import os
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ReadOnlyTemplatePolicyAsCodeAudit",
            "Effect": "Allow",
            "Action": ["cloudformation:GetTemplate", "cloudformation:GetTemplateSummary"],
            "Resource": f"arn:aws:cloudformation:*:{EXPECTED_ACCOUNT_ID}:stack/*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account

def evaluate_cfn_guard_rules(template_dict):
    resources = template_dict.get("Resources", {})
    if not resources:
        raise ValueError("Empty Resources block rejected by cfn-guard engine")
    violations = []
    for logical_id, res in resources.items():
        rtype = res.get("Type", "")
        props = res.get("Properties", {})
        if rtype == "AWS::S3::Bucket":
            pab = props.get("PublicAccessBlockConfiguration", {})
            if not all(pab.get(k) is True for k in ["BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets"]):
                violations.append(f"[{logical_id}] S3 bucket lacks full PublicAccessBlockConfiguration")
            if "BucketEncryption" not in props:
                violations.append(f"[{logical_id}] S3 bucket lacks ServerSideEncryption")
        if rtype == "AWS::EC2::SecurityGroup":
            for rule in props.get("SecurityGroupIngress", []):
                if rule.get("CidrIp") == "0.0.0.0/0" and rule.get("FromPort") in (22, 3389):
                    violations.append(f"[{logical_id}] SecurityGroup exposes admin port {rule.get('FromPort')} to 0.0.0.0/0")
    if violations:
        raise ValueError(f"cfn-guard FAIL (Exit 19): {'; '.join(violations)}")
    return {"GuardStatus": "PASS", "ExitCode": 0, "CheckedResources": len(resources)}

def generate_baseline_guard_rule():
    return (
        "rule s3_bucket_hardened {\n"
        "  Resources.*[ Type == 'AWS::S3::Bucket' ] {\n"
        "    Properties.BucketEncryption exists <<S3 encryption required>>\n"
        "  }\n"
        "}"
    )

def cleanup_resources(rule_buffer):
    if isinstance(rule_buffer, list):
        rule_buffer.clear()
    return {"status": "GUARD_CACHE_CLEARED"}
