"""
CSV Export Module.

Generates downloadable CSV reports from scan results.
"""

import csv
import io
from datetime import datetime
from typing import Any

from scanner.vulnerability_detector import ScanResult


class CSVExporter:
    """
    Exports vulnerability scan results to CSV format.

    Produces a structured spreadsheet suitable for further analysis
    in Excel, Google Sheets, or data processing pipelines.
    """

    HEADERS = [
        "File Name",
        "Line Number",
        "Severity",
        "Category",
        "Title",
        "Description",
        "Code Snippet",
        "Recommendation",
        "Source",
    ]

    def __init__(self) -> None:
        """Initialize CSV exporter."""
        self._generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def generate(self, scan_result: ScanResult) -> str:
        """
        Generate CSV content from scan results.

        Args:
            scan_result: Complete scan result object.

        Returns:
            CSV formatted string.
        """
        output = io.StringIO()
        writer = csv.writer(output, quoting=csv.QUOTE_ALL)

        # Metadata header rows
        writer.writerow(["SecureAudit Analyzer - Vulnerability Report"])
        writer.writerow(["Generated", self._generated_at])
        writer.writerow(["Files Scanned", scan_result.files_scanned])
        writer.writerow(["Total Vulnerabilities", len(scan_result.vulnerabilities)])
        writer.writerow(["Security Score", scan_result.security_score])
        writer.writerow([])

        # Column headers
        writer.writerow(self.HEADERS)

        # Vulnerability rows sorted by severity
        severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
        sorted_vulns = sorted(
            scan_result.vulnerabilities,
            key=lambda v: severity_order.get(v.severity.value, 4),
        )

        for vuln in sorted_vulns:
            writer.writerow([
                vuln.file_name,
                vuln.line_number,
                vuln.severity.value,
                vuln.category,
                vuln.title,
                vuln.description,
                vuln.code_snippet,
                vuln.recommendation,
                vuln.source,
            ])

        return output.getvalue()

    def generate_summary(self, scan_result: ScanResult) -> str:
        """
        Generate a summary CSV with severity distribution only.

        Args:
            scan_result: Complete scan result object.

        Returns:
            Summary CSV formatted string.
        """
        output = io.StringIO()
        writer = csv.writer(output)

        writer.writerow(["Severity", "Count"])
        for severity, count in scan_result.get_severity_counts().items():
            writer.writerow([severity, count])

        return output.getvalue()

    def to_bytes(self, scan_result: ScanResult) -> bytes:
        """
        Generate CSV as bytes for Streamlit download.

        Args:
            scan_result: Complete scan result object.

        Returns:
            UTF-8 encoded CSV bytes.
        """
        return self.generate(scan_result).encode("utf-8")
