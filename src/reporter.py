from rich.console import Console
from rich.table import Table

class AuditReporter:
    def __init__(self):
        self.console = Console()

    def print_table(self, results):
        table = Table(title="Appliance Audit Results")
        table.add_column("Target", style="cyan")
        table.add_column("Vulnerability", style="magenta")
        table.add_column("Status", style="green")

        for res in results:
            status_color = "red" if res['status'] == "VULNERABLE" else "green"
            table.add_row(res['target'], res['vulnerability'], f"[{status_color}]{res['status']}[/]")
        
        self.console.print(table)

    def print_findings(self, findings):
        if not findings:
            self.console.print("[green][+] No suspicious Zoho patterns found in logs.[/]")
            return

        table = Table(title="Log Analysis Findings")
        table.add_column("Line", style="yellow")
        table.add_column("Matched Pattern", style="red")
        table.add_column("Snippet", style="white")

        for f in findings:
            table.add_row(str(f['line']), f['pattern'], f['content'])
        
        self.console.print(table)