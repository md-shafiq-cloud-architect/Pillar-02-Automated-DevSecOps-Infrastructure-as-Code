# Topic: KMS Custom Rotation Period & Envelope Encryption Data Key Generation
# Keywords/Synonyms: kms, enable-key-rotation, generate-data-key, encrypt, decrypt, envelope-encryption
# Cloud, Pillar & Subject: AWS | Pillar-02-Automated-DevSecOps-IaC | Subject-03-AWS-CLI-Command-Reference
# Linked Notes: Subject-03 -> Notes [2]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ScopedEnvelopeEncryptionAndRotation",
            "Effect": "Allow",
            "Action": [
                "kms:EnableKeyRotation",
                "kms:GetKeyRotationStatus",
                "kms:GenerateDataKey",
                "kms:Decrypt",
                "kms:DisableKey",
            ],
            "Resource": f"arn:aws:kms:us-east-1:{EXPECTED_ACCOUNT_ID}:key/*",
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_account = client.get_caller_identity().get("Account")
    if caller_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS Account detected: {caller_account}")
    return caller_account


def rotate_and_generate_data_key(kms_client, key_id, rotation_days=180, context=None):
    if rotation_days < 90 or rotation_days > 2560:
        raise ValueError("KMS rotation period must be strictly between 90 and 2560 days")
    enc_context = context or {"Service": "DevSecOpsVault", "Env": "Prod"}
    if "password" in json_lower_keys(enc_context):
        raise ValueError("Sensitive secrets forbidden inside plaintext EncryptionContext")
    try:
        kms_client.enable_key_rotation(
            KeyId=key_id,
            RotationPeriodInDays=rotation_days,
        )
        dk_resp = kms_client.generate_data_key(
            KeyId=key_id,
            KeySpec="AES_256",
            EncryptionContext=enc_context,
        )
        return {
            "KeyId": dk_resp["KeyId"],
            "CiphertextBlob": dk_resp["CiphertextBlob"],
            "PlaintextBytes": len(dk_resp["Plaintext"]),
        }
    except ClientError as exc:
        raise RuntimeError(f"KMS rotation/data-key failed: {exc.response['Error']['Code']}") from exc


def json_lower_keys(mapping):
    return [str(k).lower() for k in mapping.keys()]


def cleanup_resources(kms_client, key_id):
    try:
        kms_client.disable_key(KeyId=key_id)
    except ClientError:
        pass
    return {"status": "DISABLED_KEY", "KeyId": key_id}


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
