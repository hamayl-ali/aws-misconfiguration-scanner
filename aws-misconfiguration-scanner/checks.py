"""
checks.py
----------
Evaluates normalized AWS account data (from collectors.py) against CIS AWS
Foundations Benchmark controls. Each check function takes the relevant
collected data and returns a list of findings.

Findings share a common shape: {rule, severity, cis_control, description,
resource_id, resource_type}
"""

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def check_s3_buckets(buckets: list) -> list:
    findings = []
    for b in buckets:
        pab = b.get("public_access_block")
        pab_fully_blocking = bool(pab) and all([
            pab.get("BlockPublicAcls"), pab.get("IgnorePublicAcls"),
            pab.get("BlockPublicPolicy"), pab.get("RestrictPublicBuckets"),
        ])

        if b.get("has_public_acl_grant") and not pab_fully_blocking:
            findings.append({
                "rule": "S3 Bucket Publicly Accessible via ACL",
                "severity": "critical",
                "cis_control": "CIS AWS 2.1.5",
                "description": f"Bucket '{b['name']}' grants access to AllUsers/AuthenticatedUsers "
                                f"and is not fully protected by a Public Access Block.",
                "resource_id": b["name"],
                "resource_type": "s3_bucket",
            })

        if not pab:
            findings.append({
                "rule": "S3 Bucket Missing Public Access Block",
                "severity": "high",
                "cis_control": "CIS AWS 2.1.4",
                "description": f"Bucket '{b['name']}' has no Public Access Block configuration at all.",
                "resource_id": b["name"],
                "resource_type": "s3_bucket",
            })

        if not b.get("encryption_enabled"):
            findings.append({
                "rule": "S3 Bucket Missing Default Encryption",
                "severity": "high",
                "cis_control": "CIS AWS 2.1.1",
                "description": f"Bucket '{b['name']}' has no default server-side encryption configured.",
                "resource_id": b["name"],
                "resource_type": "s3_bucket",
            })

        if not b.get("versioning_enabled"):
            findings.append({
                "rule": "S3 Bucket Versioning Disabled",
                "severity": "medium",
                "cis_control": "CIS AWS 2.1.2",
                "description": f"Bucket '{b['name']}' does not have versioning enabled.",
                "resource_id": b["name"],
                "resource_type": "s3_bucket",
            })
    return findings


def check_security_groups(groups: list) -> list:
    findings = []
    sensitive_ports = {22, 3389, 3306, 5432, 1433, 6379, 27017, 9200, 5601}
    for sg in groups:
        for rule in sg.get("ingress_rules", []):
            if "0.0.0.0/0" not in rule.get("cidr_blocks", []):
                continue
            lo, hi = rule.get("from_port"), rule.get("to_port")
            if lo is None or hi is None:
                continue
            all_ports_open = (lo == 0 and hi in (0, 65535)) or rule.get("protocol") == "-1"
            hits_sensitive = any(lo <= p <= hi for p in sensitive_ports)
            if all_ports_open or hits_sensitive:
                findings.append({
                    "rule": "Security Group Open to the World",
                    "severity": "critical",
                    "cis_control": "CIS AWS 5.2 / 5.3",
                    "description": f"Security group '{sg.get('group_name')}' ({sg['group_id']}) "
                                    f"allows 0.0.0.0/0 on port range {lo}-{hi}.",
                    "resource_id": sg["group_id"],
                    "resource_type": "security_group",
                })
    return findings


def check_ebs_volumes(volumes: list) -> list:
    findings = []
    for vol in volumes:
        if not vol.get("encrypted"):
            findings.append({
                "rule": "Unencrypted EBS Volume",
                "severity": "high",
                "cis_control": "CIS AWS 2.2.1",
                "description": f"Volume '{vol['volume_id']}' ({vol.get('size_gb')} GB) is not encrypted at rest.",
                "resource_id": vol["volume_id"],
                "resource_type": "ebs_volume",
            })
    return findings


def check_rds_instances(instances: list) -> list:
    findings = []
    for db in instances:
        if not db.get("storage_encrypted"):
            findings.append({
                "rule": "Unencrypted RDS Instance",
                "severity": "critical",
                "cis_control": "CIS AWS 2.3.1",
                "description": f"RDS instance '{db['db_instance_id']}' storage is not encrypted.",
                "resource_id": db["db_instance_id"],
                "resource_type": "rds_instance",
            })
        if db.get("publicly_accessible"):
            findings.append({
                "rule": "RDS Instance Publicly Accessible",
                "severity": "critical",
                "cis_control": "CIS AWS 2.3.2",
                "description": f"RDS instance '{db['db_instance_id']}' is reachable from the public internet.",
                "resource_id": db["db_instance_id"],
                "resource_type": "rds_instance",
            })
    return findings


def check_cloudtrail(trails: list) -> list:
    findings = []
    if not trails:
        findings.append({
            "rule": "No CloudTrail Trail Configured",
            "severity": "critical",
            "cis_control": "CIS AWS 3.1",
            "description": "No CloudTrail trail exists in this account -- no audit log of API activity.",
            "resource_id": "account",
            "resource_type": "cloudtrail",
        })
        return findings

    has_multi_region_logging = any(
        t.get("is_multi_region_trail") and t.get("is_logging") for t in trails
    )
    if not has_multi_region_logging:
        findings.append({
            "rule": "No Multi-Region CloudTrail Enabled",
            "severity": "high",
            "cis_control": "CIS AWS 3.1",
            "description": "No trail is both multi-region and actively logging -- activity in "
                            "other regions may go unrecorded.",
            "resource_id": "account",
            "resource_type": "cloudtrail",
        })

    for t in trails:
        if not t.get("log_file_validation_enabled"):
            findings.append({
                "rule": "CloudTrail Log File Validation Disabled",
                "severity": "medium",
                "cis_control": "CIS AWS 3.2",
                "description": f"Trail '{t['name']}' does not have log file integrity validation enabled.",
                "resource_id": t["name"],
                "resource_type": "cloudtrail",
            })
    return findings


def check_iam_credential_report(report: list) -> list:
    findings = []
    for row in report:
        if row.get("is_root"):
            if row.get("access_key_1_active") or row.get("access_key_2_active"):
                findings.append({
                    "rule": "Root Account Has Active Access Keys",
                    "severity": "critical",
                    "cis_control": "CIS AWS 1.4",
                    "description": "The root account has at least one active access key -- root "
                                    "should never have programmatic access keys.",
                    "resource_id": "root",
                    "resource_type": "iam_root",
                })
            if not row.get("mfa_active"):
                findings.append({
                    "rule": "Root Account Without MFA",
                    "severity": "critical",
                    "cis_control": "CIS AWS 1.5",
                    "description": "The root account does not have MFA enabled.",
                    "resource_id": "root",
                    "resource_type": "iam_root",
                })
            continue

        if row.get("password_enabled") and not row.get("mfa_active"):
            findings.append({
                "rule": "IAM User Console Access Without MFA",
                "severity": "high",
                "cis_control": "CIS AWS 1.10",
                "description": f"User '{row['user']}' has console (password) access but no MFA device.",
                "resource_id": row["user"],
                "resource_type": "iam_user",
            })

        for key_num in (1, 2):
            active = row.get(f"access_key_{key_num}_active")
            age = row.get(f"access_key_{key_num}_age_days")
            if active and age is not None and age > 90:
                findings.append({
                    "rule": "IAM Access Key Older Than 90 Days",
                    "severity": "medium",
                    "cis_control": "CIS AWS 1.14",
                    "description": f"User '{row['user']}' access key #{key_num} is {age} days old "
                                    f"and has not been rotated.",
                    "resource_id": f"{row['user']}:key{key_num}",
                    "resource_type": "iam_access_key",
                })
    return findings


def check_password_policy(policy: dict) -> list:
    findings = []
    if not policy or not policy.get("exists"):
        findings.append({
            "rule": "No Account Password Policy Set",
            "severity": "high",
            "cis_control": "CIS AWS 1.8-1.11",
            "description": "No IAM account password policy is configured -- default (weak) AWS settings apply.",
            "resource_id": "account",
            "resource_type": "iam_password_policy",
        })
        return findings

    if (policy.get("min_length") or 0) < 14:
        findings.append({
            "rule": "Weak Password Policy - Minimum Length",
            "severity": "medium",
            "cis_control": "CIS AWS 1.8",
            "description": f"Minimum password length is {policy.get('min_length')}, below the recommended 14.",
            "resource_id": "account",
            "resource_type": "iam_password_policy",
        })
    if not policy.get("requires_symbols") or not policy.get("requires_numbers"):
        findings.append({
            "rule": "Weak Password Policy - Complexity",
            "severity": "medium",
            "cis_control": "CIS AWS 1.9",
            "description": "Password policy does not require both symbols and numbers.",
            "resource_id": "account",
            "resource_type": "iam_password_policy",
        })
    return findings


def run_all_checks(data: dict) -> list:
    """data is a dict with keys: s3_buckets, security_groups, ebs_volumes,
    rds_instances, cloudtrail_trails, iam_credential_report, password_policy"""
    findings = []
    findings += check_s3_buckets(data.get("s3_buckets", []))
    findings += check_security_groups(data.get("security_groups", []))
    findings += check_ebs_volumes(data.get("ebs_volumes", []))
    findings += check_rds_instances(data.get("rds_instances", []))
    findings += check_cloudtrail(data.get("cloudtrail_trails", []))
    findings += check_iam_credential_report(data.get("iam_credential_report", []))
    findings += check_password_policy(data.get("password_policy", {}))
    return findings
