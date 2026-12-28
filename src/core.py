import requests
import paramiko
import re
import os

class ApplianceAuditor:
    def __init__(self):
        # Zyxel CVE-2020-29583 credentials
        self.zyxel_user = "zyfuser"
        self.zyxel_pass = "PrOw!aN_PQ"
        
        # Zoho Exploit Patterns (CVE-2019-8394 / CVE-2020-10189)
        self.zoho_patterns = [
            re.compile(r"/../"), # Path traversal
            re.compile(r"FileUploadServlet"), 
            re.compile(r"\.jsp.*cmd="), # Webshell execution
            re.compile(r"is_debug=true")
        ]

    def check_zyxel_credentials(self, ip):
        """Check for Zyxel hardcoded SSH account"""
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(ip, username=self.zyxel_user, password=self.zyxel_pass, timeout=5)
            client.close()
            return "VULNERABLE"
        except paramiko.AuthenticationException:
            return "SAFE"
        except Exception as e:
            return f"ERROR: {str(e)}"

    def analyze_zoho_logs(self, log_path):
        """Parse logs for unauthorized file uploads or traversal"""
        findings = []
        if not os.path.exists(log_path):
            return findings

        with open(log_path, 'r') as f:
            for line_num, line in enumerate(f, 1):
                for pattern in self.zoho_patterns:
                    if pattern.search(line):
                        findings.append({
                            "line": line_num,
                            "pattern": pattern.pattern,
                            "content": line.strip()[:100] + "..."
                        })
        return findings