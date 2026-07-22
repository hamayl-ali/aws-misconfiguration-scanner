#!/usr/bin/env python3
"""
scanner.py
-----------
AWS Account Security Misconfiguration Scanner.

Scans a real AWS account (via boto3, using your configured credentials/
profile) OR a local mock data snapshot (for offline testing and demos
without any AWS account at all). Findings are mapped to CIS AWS Foundations
Benchmark controls.

Usage:
    # Offline demo mode -- no AWS account or credentials needed
    python3 scanner.py --mock-dir sample_data/insecure_account --fail-on high

    # Live account scan (requires AWS credentials configured, e.g. via
    # `aws configure` or environment variables)
    python3 scanner.py --profile default --fail-on critical

Required IAM read permissions for live mode:
    s3:ListAllMyBuckets, s3:GetBucketAcl, s3:GetBucketPolicyStatus,
    s3:GetEncryptionConfiguration, s3:GetBucketVersioning,
    ec2:DescribeSecurityGroups, ec2:DescribeVolumes,
    rds:DescribeDBInstances, cloudtrail:DescribeTrails, cloudtrail:GetTrailStatus,
    iam:GenerateCredentialReport, iam:GetCredentialReport, iam:GetAccountPasswordPolicy

Pure Python 3 + boto3 (only external dependency, required for live mode only).
"""

import argparse
import csv
import json
import os
import sys
from datetime import datetime, timezone

from collectors import (
    fetch_s3_buckets, fetch_security_groups, fetch_ebs_volumes,
    fetch_rds_instances, fetch_cloudtrail_trails, fetch_iam_credential_report,
    fetch_password_policy,
)
from checks import run_all_checks, SEVERITY_RANK


def collect_account_data(session=None, mock_dir=None) -> dict:
    print("[+] Collecting S3 bucket configuration...")
    s3_buckets = fetch_s3_buckets(session, mock_dir)
    print("[+] Collecting security group rules...")
    security_groups = fetch_security_groups(session, mock_dir)
    print("[+] Collecting EBS volume encryption status...")
    ebs_volumes = fetch_ebs_volumes(session, mock_dir)
    print("[+] Collecting RDS instance configuration...")
    rds_instances = fetch_rds_instances(session, mock_dir)
    print("[+] Collecting CloudTrail configuration...")
    cloudtrail_trails = fetch_cloudtrail_trails(session, mock_dir)
    print("[+] Collecting IAM credential report (this can take a few seconds live)...")
    iam_credential_report = fetch_iam_credential_report(session, mock_dir)
    print("[+] Collecting account password policy...")
    password_policy = fetch_password_policy(session, mock_dir)

    return {
        "s3_buckets": s3_buckets,
        "security_groups": security_groups,
        "ebs_volumes": ebs_volumes,
        "rds_instances": rds_instances,
        "cloudtrail_trails": cloudtrail_trails,
        "iam_credential_report": iam_credential_report,
        "password_policy": password_policy,
    }


def print_console_report(findings: list, data: dict):
    resource_count = (
        len(data.get("s3_buckets", [])) + len(data.get("security_groups", [])) +
        len(data.get("ebs_volumes", [])) + len(data.get("rds_instances", [])) +
        len(data.get("cloudtrail_trails", [])) + len(data.get("iam_credential_report", []))
    )

    print("\n" + "=" * 70)
    print("AWS ACCOUNT SECURITY SCAN REPORT")
    print("=" * 70)
    print(f"Resources scanned:  {resource_count}")
    print(f"Findings:           {len(findings)}")

    by_sev = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    print("Severity breakdown:")
    for sev in ["critical", "high", "medium", "low"]:
        if sev in by_sev:
            print(f"  {sev:<10} {by_sev[sev]}")

    if findings:
        print("\n" + "-" * 70)
        for f in sorted(findings, key=lambda x: -SEVERITY_RANK[x["severity"]]):
            print(f"[{f['severity'].upper():<8}] {f['resource_type']}: {f['resource_id']}")
            print(f"           {f['rule']}  ({f['cis_control']})")
            print(f"           {f['description']}")
    print("=" * 70 + "\n")


def write_json_report(findings: list, data: dict, path: str):
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(findings),
        "findings": findings,
    }
    with open(path, "w") as f:
        json.dump(report, f, indent=2)


def write_csv_report(findings: list, path: str):
    fieldnames = ["resource_type", "resource_id", "rule", "severity", "cis_control", "description"]
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for finding in findings:
            writer.writerow({k: finding.get(k, "") for k in fieldnames})


def main():
    parser = argparse.ArgumentParser(description="AWS Account Security Misconfiguration Scanner")
    parser.add_argument("--mock-dir", help="Path to a mock data directory for offline scanning (no AWS account needed)")
    parser.add_argument("--profile", help="AWS CLI profile name to use for a live account scan")
    parser.add_argument("--region", default="us-east-1", help="AWS region for the boto3 session (live mode only)")
    parser.add_argument("--output-dir", default="logs", help="Directory for report output")
    parser.add_argument("--fail-on", choices=["low", "medium", "high", "critical", "none"],
                         default="critical",
                         help="Exit non-zero if any finding meets or exceeds this severity")
    args = parser.parse_args()

    if not args.mock_dir and not args.profile:
        print("[!] Provide either --mock-dir (offline demo) or --profile (live AWS account).")
        sys.exit(2)

    os.makedirs(args.output_dir, exist_ok=True)

    session = None
    if args.profile:
        try:
            import boto3
            session = boto3.Session(profile_name=args.profile, region_name=args.region)
        except ImportError:
            print("[!] boto3 is required for live scans: pip install boto3 --break-system-packages")
            sys.exit(2)
        except Exception as e:
            print(f"[!] Failed to create AWS session: {e}")
            sys.exit(2)

    data = collect_account_data(session=session, mock_dir=args.mock_dir)
    findings = run_all_checks(data)

    print_console_report(findings, data)

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = os.path.join(args.output_dir, f"aws_scan_{ts}.json")
    csv_path = os.path.join(args.output_dir, f"aws_scan_{ts}.csv")
    write_json_report(findings, data, json_path)
    write_csv_report(findings, csv_path)
    print(f"[+] JSON report: {json_path}")
    print(f"[+] CSV report:  {csv_path}")

    if args.fail_on == "none":
        sys.exit(0)

    threshold = SEVERITY_RANK[args.fail_on]
    blocking = [f for f in findings if SEVERITY_RANK[f["severity"]] >= threshold]
    if blocking:
        print(f"[!] {len(blocking)} finding(s) at or above '{args.fail_on}' severity.")
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
