# Appliance Sentinel

## Overview
Appliance Sentinel is a production-grade security auditing tool designed for SOC environments to detect and mitigate risks associated with legacy network appliances. It specifically targets vulnerabilities listed in the CISA KEV catalog, including hardcoded credentials in Zyxel firewalls and file-upload vulnerabilities in Zoho ManageEngine products.

## Features
- **Credential Auditor**: Checks for the `zyfuser` hardcoded account (CVE-2020-29583).
- **Log Forensic Engine**: Scans Zoho ManageEngine logs for path traversal and malicious file uploads (CVE-2019-8394, CVE-2020-10189).
- **Multi-Target Support**: Audit multiple IP ranges or log directories via YAML configuration.
- **Rich Reporting**: Generates console-based tables and JSON artifacts for SIEM ingestion.

## Setup
1. Install dependencies: `pip install -r requirements.txt`
2. Copy `config.example.yaml` to `config.yaml` and update targets.
3. Run the auditor: `python src/cli.py audit` or `python src/cli.py scan-logs --path /var/logs/manageengine/`.

## Usage
```bash
# Audit appliance credentials
python src/cli.py audit --target 192.168.1.50

# Analyze logs for Zoho exploit patterns
python src/cli.py scan-logs --path ./logs/sdp_access.log
```