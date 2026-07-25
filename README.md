# ☁️ AWS Account Security Misconfiguration Scanner

<div align="center">

A lightweight, **read-only AWS security scanner** that detects cloud misconfigurations using the **CIS AWS Foundations Benchmark**.

Supports both **live AWS accounts** and **offline mock account snapshots** for testing, demonstrations, and CI/CD pipelines.

<br>

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-Cloud%20Security-FF9900?style=for-the-badge&logo=amazonaws&logoColor=white)
![Security](https://img.shields.io/badge/CIS-Benchmark-red?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-success?style=for-the-badge)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-blue?style=for-the-badge)

</div>

---
## IMPROVED VERSION

The improved version is always in this main branch and older version will be in the other branch.


## 📖 Overview

Cloud misconfigurations remain one of the leading causes of AWS security breaches. Public S3 buckets, unrestricted security groups, disabled logging, weak IAM policies, and unencrypted storage can expose sensitive infrastructure without administrators even realizing it.

The **AWS Account Security Misconfiguration Scanner** is a lightweight command-line tool that analyzes AWS resources against the **CIS AWS Foundations Benchmark**, helping identify high-impact security issues before attackers do.

Unlike many scanners, this project also supports **offline scanning** using mock AWS account snapshots, allowing anyone to test or demonstrate the scanner **without requiring AWS credentials**.

---

# ✨ Features

- 🔍 Scan live AWS accounts using **boto3**
- 🧪 Offline mode with mock AWS account snapshots
- 🛡️ Detects common AWS security misconfigurations
- 📊 Maps findings to **CIS AWS Foundations Benchmark**
- 📄 Exports findings to **JSON** and **CSV**
- 🚨 Severity classification
  - Critical
  - High
  - Medium
  - Low
- ⚡ CI/CD friendly with configurable exit codes
- 🔒 Completely read-only (never modifies AWS resources)

---

# 🏗 Architecture

```
             Live AWS Account
                    │
          (AWS SDK / boto3 APIs)
                    │
                    ▼
             Resource Collectors
                    │
        Normalized Resource Schema
                    ▲
                    │
         Offline Mock JSON Files
                    │
                    ▼
            Security Rule Engine
                    │
                    ▼
          CIS Benchmark Evaluation
                    │
                    ▼
         JSON & CSV Security Reports
```

The scanner separates **resource collection** from **policy evaluation**, allowing the exact same security checks to work against both live AWS resources and offline datasets.

---

# 🛡 Current Security Checks

## Amazon S3

- Public Bucket ACLs
- Missing Public Access Block
- Missing Encryption
- Versioning Disabled

## Security Groups

- SSH Open to the Internet
- RDP Open to the Internet
- Unrestricted Inbound Rules

## Amazon EBS

- Unencrypted Volumes

## Amazon RDS

- Public Databases
- Missing Encryption

## CloudTrail

- Missing CloudTrail
- Multi-Region Trail Disabled
- Log File Validation Disabled

## IAM

- Root Account without MFA
- Root Access Keys Enabled
- IAM Users without MFA
- Access Keys Older than 90 Days

## Password Policy

- Missing Password Policy
- Weak Password Length
- Missing Complexity Requirements

---

# 📋 CIS Benchmark Coverage

| Category | Controls |
|----------|----------|
| IAM | 1.x |
| Password Policy | 1.8–1.14 |
| S3 | 2.1.x |
| EBS | 2.2.x |
| RDS | 2.3.x |
| CloudTrail | 3.x |
| Security Groups | 5.x |

**18 CIS AWS Foundations Benchmark checks implemented**

---

# 🚀 Usage

## Offline Mode

```bash
python scanner.py \
    --mock-dir sample_data/insecure_account \
    --fail-on critical
```

---

## Live AWS Scan

```bash
python scanner.py \
    --profile default \
    --region us-east-1 \
    --fail-on high
```

---

## Report Only

```bash
python scanner.py \
    --mock-dir sample_data/insecure_account \
    --fail-on none
```

---

# 📊 Example Output

```text
=========================================
AWS Account Security Scan
=========================================

Critical : 4
High     : 6
Medium   : 5

[CRITICAL]

✖ Public S3 Bucket
✖ Root Account Without MFA
✖ Public RDS Instance
✖ Security Group Open to Internet

Reports Generated

report.json
report.csv
```

*(Replace this section with a screenshot once you've run the project.)*

---

# 📂 Project Structure

```
.
├── scanner.py
├── collectors.py
├── checks.py
├── sample_data/
│   ├── secure_account/
│   └── insecure_account/
├── reports/
└── README.md
```

---

# 🔐 Required IAM Permissions

The scanner only requires **read-only permissions**.

```
s3:ListAllMyBuckets
s3:GetBucketAcl
s3:GetBucketVersioning
s3:GetEncryptionConfiguration

ec2:DescribeSecurityGroups
ec2:DescribeVolumes

rds:DescribeDBInstances

cloudtrail:DescribeTrails
cloudtrail:GetTrailStatus

iam:GenerateCredentialReport
iam:GetCredentialReport
iam:GetAccountPasswordPolicy
```

> **No Create, Update, Delete, or Modify permissions are ever requested.**

---

# 🧪 Testing

### Scan an insecure account

```bash
python scanner.py --mock-dir sample_data/insecure_account
```

Expected:

- Findings detected
- Exit code **1**

---

### Scan a secure account

```bash
python scanner.py --mock-dir sample_data/secure_account
```

Expected:

- No findings
- Exit code **0**

---

# 🛠 Tech Stack

- Python 3
- boto3
- AWS SDK
- JSON
- CSV
- CIS AWS Foundations Benchmark

---

# 🚧 Future Improvements

- Multi-account scanning
- Multi-region support
- HTML reports
- GitHub Actions integration
- AWS Security Hub integration
- Auto-remediation suggestions
- Rich terminal UI
- Unit testing with botocore Stubber

---

# ⚠️ Limitations

- Partial CIS Benchmark coverage
- Single AWS account per scan
- Single region per execution
- Sequential API requests
- Offline mode uses normalized mock data
- No automatic remediation

---

# 🤝 Contributing

Contributions are welcome!

Feel free to fork the repository, improve the scanner, and submit a pull request.

---

# 📜 License

Licensed under the **MIT License**.

---

<div align="center">

### ⭐ If you found this project useful, consider giving it a star!

Built with ❤️ by **Hamayl Ali**

</div>
