"""
PDF Report Generator Module.

Creates professional PDF security assessment reports.
"""

import io
from datetime import datetime
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm, inch
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from scanner.vulnerability_detector import ScanResult, SeverityLevel


class PDFReportGenerator:
    """
    Generates professional PDF security assessment reports.

    Includes executive summary, severity distribution,
    and detailed vulnerability findings.
    """

    # Dark cybersecurity theme colors for PDF
    THEME_PRIMARY = colors.HexColor("#0D1B2A")
    THEME_ACCENT = colors.HexColor("#00B4D8")
    THEME_CRITICAL = colors.HexColor("#FF1744")
    THEME_HIGH = colors.HexColor("#FF6D00")
    THEME_MEDIUM = colors.HexColor("#FFD600")
    THEME_LOW = colors.HexColor("#00E676")
    THEME_TEXT = colors.HexColor("#E0E0E0")
    THEME_HEADER_BG = colors.HexColor("#1B2838")

    def __init__(self) -> None:
        """Initialize PDF generator with styles."""
        self._generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._styles = getSampleStyleSheet()
        self._custom_styles = self._build_custom_styles()

    def _build_custom_styles(self) -> dict[str, ParagraphStyle]:
        """Create custom paragraph styles for the report."""
        return {
            "title": ParagraphStyle(
                "CustomTitle",
                parent=self._styles["Title"],
                fontSize=24,
                textColor=self.THEME_ACCENT,
                alignment=TA_CENTER,
                spaceAfter=20,
            ),
            "subtitle": ParagraphStyle(
                "CustomSubtitle",
                parent=self._styles["Normal"],
                fontSize=12,
                textColor=colors.grey,
                alignment=TA_CENTER,
                spaceAfter=30,
            ),
            "heading": ParagraphStyle(
                "CustomHeading",
                parent=self._styles["Heading2"],
                fontSize=14,
                textColor=self.THEME_PRIMARY,
                spaceBefore=15,
                spaceAfter=10,
            ),
            "body": ParagraphStyle(
                "CustomBody",
                parent=self._styles["Normal"],
                fontSize=10,
                textColor=colors.black,
                spaceAfter=6,
            ),
            "vuln_title": ParagraphStyle(
                "VulnTitle",
                parent=self._styles["Normal"],
                fontSize=10,
                textColor=colors.black,
                fontName="Helvetica-Bold",
            ),
        }

    def generate(self, scan_result: ScanResult) -> bytes:
        """
        Generate a complete PDF report.

        Args:
            scan_result: Complete scan result object.

        Returns:
            PDF file content as bytes.
        """
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            rightMargin=2 * cm,
            leftMargin=2 * cm,
            topMargin=2 * cm,
            bottomMargin=2 * cm,
        )

        elements = self._build_report_elements(scan_result)
        doc.build(elements)

        buffer.seek(0)
        return buffer.getvalue()

    def _build_report_elements(self, scan_result: ScanResult) -> list:
        """Assemble all PDF report sections."""
        elements: list = []
        styles = self._custom_styles

        # Title page
        elements.append(Paragraph("SecureAudit Analyzer", styles["title"]))
        elements.append(
            Paragraph("Security Assessment Report", styles["subtitle"])
        )
        elements.append(
            Paragraph(f"Generated: {self._generated_at}", styles["subtitle"])
        )
        elements.append(HRFlowable(width="100%", thickness=2, color=self.THEME_ACCENT))
        elements.append(Spacer(1, 0.5 * inch))

        # Executive Summary
        elements.append(Paragraph("Executive Summary", styles["heading"]))
        summary_data = [
            ["Metric", "Value"],
            ["Files Scanned", str(scan_result.files_scanned)],
            ["Total Vulnerabilities", str(len(scan_result.vulnerabilities))],
            ["Security Score", f"{scan_result.security_score}/100"],
        ]
        summary_table = self._create_styled_table(summary_data, col_widths=[3 * inch, 2 * inch])
        elements.append(summary_table)
        elements.append(Spacer(1, 0.3 * inch))

        # Severity Distribution
        elements.append(Paragraph("Risk Distribution", styles["heading"]))
        severity_counts = scan_result.get_severity_counts()
        severity_data = [["Severity", "Count", "Risk Level"]]
        for level in SeverityLevel:
            count = severity_counts.get(level.value, 0)
            severity_data.append([level.value, str(count), self._risk_label(level.value)])

        severity_table = self._create_severity_table(severity_data)
        elements.append(severity_table)
        elements.append(Spacer(1, 0.3 * inch))

        # Detailed Findings
        elements.append(Paragraph("Detailed Findings", styles["heading"]))

        if not scan_result.vulnerabilities:
            elements.append(
                Paragraph(
                    "No vulnerabilities detected. Code appears secure.",
                    styles["body"],
                )
            )
        else:
            severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
            sorted_vulns = sorted(
                scan_result.vulnerabilities,
                key=lambda v: severity_order.get(v.severity.value, 4),
            )

            for i, vuln in enumerate(sorted_vulns, 1):
                elements.append(
                    Paragraph(
                        f"{i}. [{vuln.severity.value}] {vuln.title}",
                        styles["vuln_title"],
                    )
                )
                elements.append(
                    Paragraph(
                        f"File: {vuln.file_name} | Line: {vuln.line_number} | "
                        f"Category: {vuln.category}",
                        styles["body"],
                    )
                )
                elements.append(
                    Paragraph(f"Description: {vuln.description}", styles["body"])
                )
                if vuln.code_snippet:
                    elements.append(
                        Paragraph(f"Code: {vuln.code_snippet}", styles["body"])
                    )
                elements.append(
                    Paragraph(
                        f"Recommendation: {vuln.recommendation}", styles["body"]
                    )
                )
                elements.append(Spacer(1, 0.15 * inch))

        # Footer
        elements.append(Spacer(1, 0.5 * inch))
        elements.append(HRFlowable(width="100%", thickness=1, color=colors.grey))
        elements.append(
            Paragraph(
                "Report generated by SecureAudit Analyzer | "
                "For authorized security assessment use only",
                ParagraphStyle(
                    "Footer",
                    parent=self._styles["Normal"],
                    fontSize=8,
                    textColor=colors.grey,
                    alignment=TA_CENTER,
                ),
            )
        )

        return elements

    def _create_styled_table(
        self, data: list[list[str]], col_widths: list | None = None
    ) -> Table:
        """Create a styled data table."""
        table = Table(data, colWidths=col_widths)
        table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), self.THEME_HEADER_BG),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 10),
                ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F5F5F5")]),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ])
        )
        return table

    def _create_severity_table(self, data: list[list[str]]) -> Table:
        """Create severity distribution table with color-coded rows."""
        table = Table(data, colWidths=[2 * inch, 1.5 * inch, 2 * inch])
        style_commands = [
            ("BACKGROUND", (0, 0), (-1, 0), self.THEME_HEADER_BG),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 10),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ]

        severity_colors = {
            "Critical": self.THEME_CRITICAL,
            "High": self.THEME_HIGH,
            "Medium": self.THEME_MEDIUM,
            "Low": self.THEME_LOW,
        }

        for row_idx, row in enumerate(data[1:], start=1):
            severity = row[0]
            if severity in severity_colors:
                style_commands.append(
                    ("BACKGROUND", (0, row_idx), (0, row_idx), severity_colors[severity])
                )
                style_commands.append(
                    ("TEXTCOLOR", (0, row_idx), (0, row_idx), colors.white)
                )

        table.setStyle(TableStyle(style_commands))
        return table

    @staticmethod
    def _risk_label(severity: str) -> str:
        """Map severity to human-readable risk label."""
        labels = {
            "Critical": "Immediate Action Required",
            "High": "High Priority",
            "Medium": "Should Be Addressed",
            "Low": "Informational",
        }
        return labels.get(severity, "Unknown")
