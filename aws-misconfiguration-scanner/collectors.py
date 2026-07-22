"""
collectors.py
--------------
Fetches AWS account configuration data, either live via boto3 or from local
mock JSON snapshots (for offline testing/demo without real AWS credentials).

Each collector returns the SAME normalized schema regardless of source, so
checks.py never needs to know whether it's looking at a live account or a
mock snapshot. This mirrors how tools like Prowler/ScoutSuite separate
"data collection" from "policy evaluation."

Mock data lives under sample_data/ as JSON files matching the normalized
schema directly (not raw boto3 API responses) -- see README for why.
"""

import json
import os
import csv
import io
import base64
from datetime import datetime, timezone


def _load_mock(mock_dir: str, filename: str):
    path = os.path.join(mock_dir, filename)
    if not os.path.exists(path):
        return []
    with open(path, "r") as f:
        return json.load(f)


# ---------------------------------------------------------------------------
# S3
# ---------------------------------------------------------------------------

def fetch_s3_buckets(session=None, mock_dir=None) -> list:
    """Returns: [{name, region, public_access_block, has_public_acl_grant,
                  encryption_enabled, versioning_enabled}]"""
    if mock_dir:
        return _load_mock(mock_dir, "s3_buckets.json")

    s3 = session.client("s3")
    results = []
    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket["Name"]
        entry = {"name": name, "region": None, "public_access_block": None,
                 "has_public_acl_grant": False, "encryption_enabled": False,
                 "versioning_enabled": False}
        try:
            loc = s3.get_bucket_location(Bucket=name).get("LocationConstraint")
            entry["region"] = loc or "us-east-1"
        except Exception:
            pass
        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            entry["public_access_block"] = pab
        except s3.exceptions.ClientError:
            entry["public_access_block"] = None  # no PAB configured at all
        try:
            acl = s3.get_bucket_acl(Bucket=name)
            for grant in acl.get("Grants", []):
                uri = grant.get("Grantee", {}).get("URI", "")
                if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                    entry["has_public_acl_grant"] = True
        except Exception:
            pass
        try:
            s3.get_bucket_encryption(Bucket=name)
            entry["encryption_enabled"] = True
        except Exception:
            entry["encryption_enabled"] = False
        try:
            vers = s3.get_bucket_versioning(Bucket=name)
            entry["versioning_enabled"] = vers.get("Status") == "Enabled"
        except Exception:
            pass
        results.append(entry)
    return results


# ---------------------------------------------------------------------------
# EC2 Security Groups
# ---------------------------------------------------------------------------

def fetch_security_groups(session=None, mock_dir=None) -> list:
    """Returns: [{group_id, group_name, vpc_id, ingress_rules: [{from_port,
                  to_port, protocol, cidr_blocks}]}]"""
    if mock_dir:
        return _load_mock(mock_dir, "security_groups.json")

    ec2 = session.client("ec2")
    results = []
    for sg in ec2.describe_security_groups().get("SecurityGroups", []):
        ingress_rules = []
        for perm in sg.get("IpPermissions", []):
            cidrs = [r["CidrIp"] for r in perm.get("IpRanges", [])]
            ingress_rules.append({
                "from_port": perm.get("FromPort"),
                "to_port": perm.get("ToPort"),
                "protocol": perm.get("IpProtocol"),
                "cidr_blocks": cidrs,
            })
        results.append({
            "group_id": sg["GroupId"],
            "group_name": sg.get("GroupName"),
            "vpc_id": sg.get("VpcId"),
            "ingress_rules": ingress_rules,
        })
    return results


# ---------------------------------------------------------------------------
# EBS Volumes
# ---------------------------------------------------------------------------

def fetch_ebs_volumes(session=None, mock_dir=None) -> list:
    """Returns: [{volume_id, availability_zone, encrypted, size_gb}]"""
    if mock_dir:
        return _load_mock(mock_dir, "ebs_volumes.json")

    ec2 = session.client("ec2")
    results = []
    for vol in ec2.describe_volumes().get("Volumes", []):
        results.append({
            "volume_id": vol["VolumeId"],
            "availability_zone": vol.get("AvailabilityZone"),
            "encrypted": vol.get("Encrypted", False),
            "size_gb": vol.get("Size"),
        })
    return results


# ---------------------------------------------------------------------------
# RDS Instances
# ---------------------------------------------------------------------------

def fetch_rds_instances(session=None, mock_dir=None) -> list:
    """Returns: [{db_instance_id, engine, storage_encrypted, publicly_accessible}]"""
    if mock_dir:
        return _load_mock(mock_dir, "rds_instances.json")

    rds = session.client("rds")
    results = []
    for db in rds.describe_db_instances().get("DBInstances", []):
        results.append({
            "db_instance_id": db["DBInstanceIdentifier"],
            "engine": db.get("Engine"),
            "storage_encrypted": db.get("StorageEncrypted", False),
            "publicly_accessible": db.get("PubliclyAccessible", False),
        })
    return results


# ---------------------------------------------------------------------------
# CloudTrail
# ---------------------------------------------------------------------------

def fetch_cloudtrail_trails(session=None, mock_dir=None) -> list:
    """Returns: [{name, is_multi_region_trail, log_file_validation_enabled,
                  is_logging}]"""
    if mock_dir:
        return _load_mock(mock_dir, "cloudtrail_trails.json")

    ct = session.client("cloudtrail")
    results = []
    trails = ct.describe_trails().get("trailList", [])
    for trail in trails:
        name = trail["Name"]
        status = ct.get_trail_status(Name=trail["TrailARN"])
        results.append({
            "name": name,
            "is_multi_region_trail": trail.get("IsMultiRegionTrail", False),
            "log_file_validation_enabled": trail.get("LogFileValidationEnabled", False),
            "is_logging": status.get("IsLogging", False),
        })
    return results


# ---------------------------------------------------------------------------
# IAM Credential Report (root usage, MFA, access key age -- the primary
# source for CIS IAM checks)
# ---------------------------------------------------------------------------

def fetch_iam_credential_report(session=None, mock_dir=None) -> list:
    """Returns: [{user, arn, is_root, mfa_active, password_enabled,
                  access_key_1_active, access_key_1_age_days,
                  access_key_2_active, access_key_2_age_days}]"""
    if mock_dir:
        return _load_mock(mock_dir, "iam_credential_report.json")

    iam = session.client("iam")
    # Credential reports are generated async; poll briefly for readiness.
    import time
    iam.generate_credential_report()
    for _ in range(5):
        resp = iam.get_credential_report()
        if resp.get("Content"):
            break
        time.sleep(2)
    else:
        return []

    csv_text = resp["Content"].decode("utf-8") if isinstance(resp["Content"], bytes) else resp["Content"]
    reader = csv.DictReader(io.StringIO(csv_text))
    results = []
    now = datetime.now(timezone.utc)

    def _age_days(date_str):
        if not date_str or date_str in ("N/A", "not_supported"):
            return None
        try:
            dt = datetime.strptime(date_str.split("T")[0], "%Y-%m-%d").replace(tzinfo=timezone.utc)
            return (now - dt).days
        except Exception:
            return None

    for row in reader:
        results.append({
            "user": row.get("user"),
            "arn": row.get("arn"),
            "is_root": row.get("user") == "<root_account>",
            "mfa_active": row.get("mfa_active") == "true",
            "password_enabled": row.get("password_enabled") == "true",
            "access_key_1_active": row.get("access_key_1_active") == "true",
            "access_key_1_age_days": _age_days(row.get("access_key_1_last_rotated")),
            "access_key_2_active": row.get("access_key_2_active") == "true",
            "access_key_2_age_days": _age_days(row.get("access_key_2_last_rotated")),
        })
    return results


# ---------------------------------------------------------------------------
# Account Password Policy
# ---------------------------------------------------------------------------

def fetch_password_policy(session=None, mock_dir=None):
    """Returns: {min_length, requires_symbols, requires_numbers,
                 max_age_days, exists} or None-ish defaults if not set."""
    if mock_dir:
        result = _load_mock(mock_dir, "password_policy.json")
        return result if result else {"exists": False}

    iam = session.client("iam")
    try:
        policy = iam.get_account_password_policy()["PasswordPolicy"]
        return {
            "exists": True,
            "min_length": policy.get("MinimumPasswordLength", 0),
            "requires_symbols": policy.get("RequireSymbols", False),
            "requires_numbers": policy.get("RequireNumbers", False),
            "max_age_days": policy.get("MaxPasswordAge"),
        }
    except iam.exceptions.NoSuchEntityException:
        return {"exists": False}
