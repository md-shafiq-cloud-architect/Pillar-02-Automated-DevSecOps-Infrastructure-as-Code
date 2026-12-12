# Topic: AWS WAFv2 PII-Redacted Logging & Sampled Blocked Request Audit
# Keywords/Synonyms: wafv2, put-logging-configuration, delete-logging-configuration, get-sampled-requests
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [11]

import datetime
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "WafV2RedactedLoggingAndSampledAudit",
            "Effect": "Allow",
            "Action": [
                "wafv2:PutLoggingConfiguration",
                "wafv2:DeleteLoggingConfiguration",
                "wafv2:GetSampledRequests",
            ],
            "Resource": f"arn:aws:wafv2:*:{EXPECTED_ACCOUNT_ID}:regional/webacl/*",
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account


def enable_redacted_waf_logging_and_audit(waf_client, web_acl_arn, log_dest_arn, rule_metric_name, scope="REGIONAL"):
    if not log_dest_arn.startswith("arn:aws:"):
        raise ValueError("Valid Firehose, S3, or CloudWatch Logs ARN required for WAFv2 logging")
    redacted = [
        {"SingleHeader": {"Name": "authorization"}},
        {"SingleHeader": {"Name": "cookie"}},
    ]
    now = datetime.datetime.now(datetime.timezone.utc)
    start = now - datetime.timedelta(hours=1)
    try:
        log_resp = waf_client.put_logging_configuration(
            LoggingConfiguration={
                "ResourceArn": web_acl_arn,
                "LogDestinationConfigs": [log_dest_arn],
                "RedactedFields": redacted,
            }
        )
        samp_resp = waf_client.get_sampled_requests(
            WebAclArn=web_acl_arn,
            RuleMetricName=rule_metric_name,
            Scope=scope,
            TimeWindow={"StartTime": start, "EndTime": now},
            MaxItems=50,
        )
        return {
            "ResourceArn": log_resp["LoggingConfiguration"]["ResourceArn"],
            "RedactedCount": len(redacted),
            "SampledCount": len(samp_resp.get("SampledRequests", [])),
        }
    except ClientError as exc:
        raise RuntimeError(f"WAFv2 logging/audit failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(waf_client, web_acl_arn):
    try:
        waf_client.delete_logging_configuration(ResourceArn=web_acl_arn)
    except ClientError:
        pass
    return {"status": "DELETED_WAF_LOGGING", "ResourceArn": web_acl_arn}
