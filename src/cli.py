#!/usr/bin/env python3
import click
import yaml
import sys
from src.core import ApplianceAuditor
from src.reporter import AuditReporter

@click.group()
def main():
    """Appliance Sentinel: KEV Vulnerability Auditor CLI"""
    pass

@main.command()
@click.option('--target', help='Specific IP address to audit')
@click.option('--config', default='config.example.yaml', help='Path to config file')
def audit(target, config):
    """Audit appliances for hardcoded credentials (CVE-2020-29583)"""
    with open(config, 'r') as f:
        cfg = yaml.safe_load(f)
    
    targets = [target] if target else [t['ip'] for t in cfg.get('targets', []) if t['type'] == 'zyxel']
    
    auditor = ApplianceAuditor()
    results = []
    
    for ip in targets:
        click.echo(f"[*] Auditing {ip} for Zyxel hardcoded credentials...")
        status = auditor.check_zyxel_credentials(ip)
        results.append({"target": ip, "vulnerability": "CVE-2020-29583", "status": status})
    
    reporter = AuditReporter()
    reporter.print_table(results)

@main.command()
@click.option('--path', required=True, help='Path to log file or directory')
def scan_logs(path):
    """Scan logs for Zoho ManageEngine exploit patterns (CVE-2019-8394)"""
    auditor = ApplianceAuditor()
    click.echo(f"[*] Scanning logs at {path} for Zoho exploit patterns...")
    findings = auditor.analyze_zoho_logs(path)
    
    reporter = AuditReporter()
    reporter.print_findings(findings)

if __name__ == '__main__':
    main()