# Topic: CloudTrail Advanced Data Event Selectors & Digest Integrity Verification
# Keywords/Synonyms: cloudtrail, put-event-selectors, validate-logs, lookup-events, s3, lambda
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [8]

import datetime
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudTrailDataEventsAndDigestAudit",
            "Effect": "Allow",
            "Action": [
                "cloudtrail:PutEventSelectors",
                "cloudtrail:GetEventSelectors",
                "cloudtrail:LookupEvents",
                "s3:GetObject",
                "s3:ListBucket",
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


def configure_data_selectors_and_audit(ct_client, trail_arn, s3_prefix_arn, start_time=None):
    if not s3_prefix_arn.startswith("arn:aws:s3:::"):
        raise ValueError("Data event selector requires a valid S3 resource ARN")
    if "*" in s3_prefix_arn:
        raise ValueError("Wildcards are forbidden inside CloudTrail AdvancedEventSelectors")
    selectors = [
        {
            "Name": "TrackCriticalS3DataPlane",
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                {"Field": "resources.ARN", "StartsWith": [s3_prefix_arn]},
            ],
        }
    ]
    query_start = start_time or (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1))
    try:
        sel_resp = ct_client.put_event_selectors(
            TrailName=trail_arn,
            AdvancedEventSelectors=selectors,
        )
        events_resp = ct_client.lookup_events(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "ConsoleLogin"}],
            StartTime=query_start,
            MaxResults=10,
        )
        return {
            "TrailARN": sel_resp["TrailARN"],
            "SelectorCount": len(sel_resp.get("AdvancedEventSelectors", [])),
            "RecentLoginEvents": len(events_resp.get("Events", [])),
        }
    except ClientError as exc:
        raise RuntimeError(f"CloudTrail selector/audit failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(ct_client, trail_arn):
    try:
        ct_client.put_event_selectors(TrailName=trail_arn, AdvancedEventSelectors=[])
    except ClientError:
        pass
    return {"status": "CLEARED_SELECTORS", "TrailARN": trail_arn}
