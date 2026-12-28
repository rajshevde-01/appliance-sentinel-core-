import pytest
from unittest.mock import MagicMock, patch
from src.core import ApplianceAuditor

def test_zyxel_vuln_detection():
    auditor = ApplianceAuditor()
    with patch('paramiko.SSHClient.connect') as mock_connect:
        # Simulate successful login (Vulnerable)
        mock_connect.return_value = None
        result = auditor.check_zyxel_credentials("1.1.1.1")
        assert result == "VULNERABLE"

def test_zyxel_safe_detection():
    auditor = ApplianceAuditor()
    with patch('paramiko.SSHClient.connect') as mock_connect:
        import paramiko
        # Simulate Auth failure (Safe)
        mock_connect.side_effect = paramiko.AuthenticationException("Failed")
        result = auditor.check_zyxel_credentials("1.1.1.1")
        assert result == "SAFE"

def test_zoho_log_analysis(tmp_path):
    auditor = ApplianceAuditor()
    d = tmp_path / "logs"
    d.mkdir()
    log_file = d / "access.log"
    log_file.write_text("127.0.0.1 - - [01/Jan/2024] \"POST /FileUploadServlet?dest=../../test.jsp HTTP/1.1\" 200")
    
    findings = auditor.analyze_zoho_logs(str(log_file))
    assert len(findings) > 0
    assert "FileUploadServlet" in findings[0]['pattern']