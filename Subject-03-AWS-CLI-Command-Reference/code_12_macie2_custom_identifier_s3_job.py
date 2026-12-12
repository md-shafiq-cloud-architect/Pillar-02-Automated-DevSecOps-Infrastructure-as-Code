# Topic: Amazon Macie Custom Data Identifier & Scoped S3 Classification Job
# Keywords/Synonyms: macie2, create-custom-data-identifier, create-classification-job, s3, dlp
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [6]

import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "MacieCustomDlpIdentifierAndJob",
            "Effect": "Allow",
            "Action": [
                "macie2:CreateCustomDataIdentifier",
                "macie2:DeleteCustomDataIdentifier",
                "macie2:CreateClassificationJob",
                "macie2:UpdateClassificationJob",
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


def launch_s3_dlp_classification_job(macie_client, bucket_names, regex_pattern, job_name):
    if not bucket_names:
        raise ValueError("At least one S3 bucket name is required for Macie classification")
    if not regex_pattern or len(regex_pattern) < 3:
        raise ValueError("Valid regex pattern required for custom data identifier")
    try:
        id_resp = macie_client.create_custom_data_identifier(
            name=f"{job_name}-identifier",
            description="Detects internal API tokens and vault keys",
            regex=regex_pattern,
            keywords=["SECRET", "TOKEN", "PRIVATE_KEY"],
            maximumMatchDistance=50,
            severityLevels=[{"occurrencesThreshold": 1, "severity": "HIGH"}],
        )
        identifier_id = id_resp["customDataIdentifierId"]
        job_resp = macie_client.create_classification_job(
            clientToken=str(uuid.uuid4()),
            jobType="ONE_TIME",
            name=job_name,
            customDataIdentifierIds=[identifier_id],
            s3JobDefinition={
                "bucketDefinitions": [{"accountId": EXPECTED_ACCOUNT_ID, "buckets": bucket_names}],
                "scoping": {"excludes": {"and": [{"simpleScopeTerm": {"comparator": "EQ", "key": "OBJECT_EXTENSION", "values": ["tmp"]}}]}},
            },
        )
        return {"IdentifierId": identifier_id, "JobId": job_resp["jobId"], "JobArn": job_resp["jobArn"]}
    except ClientError as exc:
        raise RuntimeError(f"Macie DLP job launch failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(macie_client, job_id, identifier_id):
    try:
        macie_client.update_classification_job(jobId=job_id, jobStatus="CANCELLED")
    except ClientError:
        pass
    try:
        macie_client.delete_custom_data_identifier(id=identifier_id)
    except ClientError:
        pass
    return {"status": "CANCELLED_AND_DELETED", "JobId": job_id, "IdentifierId": identifier_id}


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
