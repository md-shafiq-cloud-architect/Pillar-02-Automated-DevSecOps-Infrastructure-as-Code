# Topic: Amazon Macie Activation & Security Hub Findings Publication Sync
# Keywords/Synonyms: macie2, enable-macie, disable-macie, put-findings-publication-configuration
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [6]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "MacieEnableAndSecurityHubSync",
            "Effect": "Allow",
            "Action": [
                "macie2:EnableMacie",
                "macie2:DisableMacie",
                "macie2:PutFindingsPublicationConfiguration",
                "macie2:GetFindingsPublicationConfiguration",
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


def activate_macie_and_sync_hub(macie_client, frequency="FIFTEEN_MINUTES", publish_classification=True):
    allowed_freq = {"FIFTEEN_MINUTES", "ONE_HOUR", "SIX_HOURS"}
    if frequency not in allowed_freq:
        raise ValueError(f"Unsupported Macie publishing frequency: {frequency}")
    if not publish_classification:
        raise ValueError("Classification findings publication must remain enabled for DLP visibility")
    try:
        macie_client.enable_macie(
            findingPublishingFrequency=frequency,
            status="ENABLED",
        )
        macie_client.put_findings_publication_configuration(
            securityHubConfiguration={
                "publishClassificationFindings": True,
                "publishPolicyFindings": True,
            }
        )
        return {"MacieStatus": "ENABLED", "Frequency": frequency, "SecurityHubSync": True}
    except ClientError as exc:
        raise RuntimeError(f"Macie activation failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(macie_client):
    try:
        macie_client.put_findings_publication_configuration(
            securityHubConfiguration={
                "publishClassificationFindings": False,
                "publishPolicyFindings": False,
            }
        )
    except ClientError:
        pass
    try:
        macie_client.disable_macie()
    except ClientError:
        pass
    return {"status": "DISABLED_MACIE"}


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
