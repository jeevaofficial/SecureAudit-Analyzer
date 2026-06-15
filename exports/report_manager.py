"""
Report Manager Module.

Unified interface for generating and managing all export formats.
"""

from datetime import datetime
from typing import Any

from reports.json_export import JSONExporter
from scanner.vulnerability_detector import ScanResult
from utils.csv_export import CSVExporter
from utils.pdf_generator import PDFReportGenerator


class ReportManager:
    """
    Centralized report generation and export management.

    Coordinates PDF, CSV, and JSON export generation
    with consistent naming and metadata.
    """

    def __init__(self) -> None:
        """Initialize report manager with all exporters."""
        self.pdf_generator = PDFReportGenerator()
        self.csv_exporter = CSVExporter()
        self.json_exporter = JSONExporter()

    def generate_pdf(self, scan_result: ScanResult) -> bytes:
        """
        Generate PDF security assessment report.

        Args:
            scan_result: Complete scan result.

        Returns:
            PDF file bytes.
        """
        return self.pdf_generator.generate(scan_result)

    def generate_csv(self, scan_result: ScanResult) -> bytes:
        """
        Generate CSV vulnerability export.

        Args:
            scan_result: Complete scan result.

        Returns:
            CSV file bytes.
        """
        return self.csv_exporter.to_bytes(scan_result)

    def generate_json(self, scan_result: ScanResult) -> bytes:
        """
        Generate JSON vulnerability export.

        Args:
            scan_result: Complete scan result.

        Returns:
            JSON file bytes.
        """
        return self.json_exporter.to_bytes(scan_result)

    def get_export_filename(self, format_type: str) -> str:
        """
        Generate timestamped filename for export.

        Args:
            format_type: File format (pdf, csv, json).

        Returns:
            Formatted filename string.
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        extensions = {"pdf": "pdf", "csv": "csv", "json": "json"}
        ext = extensions.get(format_type, "txt")
        return f"secureaudit_report_{timestamp}.{ext}"

    def get_all_exports(self, scan_result: ScanResult) -> dict[str, Any]:
        """
        Generate all export formats at once.

        Args:
            scan_result: Complete scan result.

        Returns:
            Dictionary with format keys and file data.
        """
        return {
            "pdf": {
                "data": self.generate_pdf(scan_result),
                "filename": self.get_export_filename("pdf"),
                "mime": "application/pdf",
            },
            "csv": {
                "data": self.generate_csv(scan_result),
                "filename": self.get_export_filename("csv"),
                "mime": "text/csv",
            },
            "json": {
                "data": self.generate_json(scan_result),
                "filename": self.get_export_filename("json"),
                "mime": "application/json",
            },
        }
