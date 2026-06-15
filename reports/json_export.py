"""
JSON Export Module.

Generates structured JSON reports from scan results.
"""

import json
from datetime import datetime
from typing import Any

from scanner.vulnerability_detector import ScanResult


class JSONExporter:
    """
    Exports vulnerability scan results to JSON format.

    Produces machine-readable output suitable for CI/CD integration,
    security dashboards, and automated remediation pipelines.
    """

    def __init__(self) -> None:
        """Initialize JSON exporter."""
        self._generated_at = datetime.now().isoformat()

    def generate(self, scan_result: ScanResult) -> str:
        """
        Generate formatted JSON report.

        Args:
            scan_result: Complete scan result object.

        Returns:
            Pretty-printed JSON string.
        """
        report = self._build_report_dict(scan_result)
        return json.dumps(report, indent=2, ensure_ascii=False)

    def _build_report_dict(self, scan_result: ScanResult) -> dict[str, Any]:
        """Build the complete report dictionary."""
        return {
            "report_metadata": {
                "tool": "SecureAudit Analyzer",
                "version": "1.0.0",
                "generated_at": self._generated_at,
                "report_type": "security_assessment",
            },
            "scan_summary": {
                "files_scanned": scan_result.files_scanned,
                "total_vulnerabilities": len(scan_result.vulnerabilities),
                "security_score": scan_result.security_score,
                "severity_distribution": scan_result.get_severity_counts(),
            },
            "vulnerabilities": [v.to_dict() for v in scan_result.vulnerabilities],
        }

    def to_bytes(self, scan_result: ScanResult) -> bytes:
        """
        Generate JSON as bytes for Streamlit download.

        Args:
            scan_result: Complete scan result object.

        Returns:
            UTF-8 encoded JSON bytes.
        """
        return self.generate(scan_result).encode("utf-8")
