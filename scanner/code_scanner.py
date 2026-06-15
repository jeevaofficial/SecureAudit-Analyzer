"""
Code Scanner Module.

Orchestrates file scanning, Bandit integration, and result aggregation.
"""

import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

from scanner.vulnerability_detector import (
    ScanResult,
    Vulnerability,
    VulnerabilityDetector,
)


class CodeScanner:
    """
    Main code scanning orchestrator.

    Handles file uploads, pattern-based scanning, Bandit static analysis,
    and aggregates results into a unified ScanResult.
    """

    def __init__(self) -> None:
        """Initialize scanner with vulnerability detector."""
        self.detector = VulnerabilityDetector()
        self._scan_history: list[dict[str, Any]] = []

    @property
    def scan_history(self) -> list[dict[str, Any]]:
        """Return historical scan records for trend analysis."""
        return self._scan_history

    def scan_file(self, file_content: str, file_name: str) -> list[Vulnerability]:
        """
        Scan a single Python file for vulnerabilities.

        Args:
            file_content: Source code content.
            file_name: Original filename.

        Returns:
            Combined list of pattern and Bandit vulnerabilities.
        """
        all_vulnerabilities: list[Vulnerability] = []

        # Pattern-based vulnerability detection
        pattern_vulns = self.detector.scan_source(file_content, file_name)
        all_vulnerabilities.extend(pattern_vulns)

        # Bandit static analysis integration
        bandit_vulns = self._run_bandit(file_content, file_name)
        all_vulnerabilities.extend(bandit_vulns)

        return self.detector.deduplicate_vulnerabilities(all_vulnerabilities)

    def scan_files(
        self, files: list[tuple[str, str]]
    ) -> ScanResult:
        """
        Scan multiple Python files and aggregate results.

        Args:
            files: List of (file_name, file_content) tuples.

        Returns:
            Complete ScanResult with security score.
        """
        all_vulnerabilities: list[Vulnerability] = []

        for file_name, file_content in files:
            file_vulns = self.scan_file(file_content, file_name)
            all_vulnerabilities.extend(file_vulns)

        result = self.detector.build_scan_result(
            all_vulnerabilities, files_scanned=len(files)
        )

        # Record scan in history for trend tracking
        self._record_scan(result)

        return result

    def _run_bandit(self, source_code: str, file_name: str) -> list[Vulnerability]:
        """
        Execute Bandit static analysis on source code.

        Writes code to a temporary file, runs Bandit, and parses results.

        Args:
            source_code: Python source to analyze.
            file_name: Display name for the file.

        Returns:
            Vulnerabilities found by Bandit, or empty list on failure.
        """
        vulnerabilities: list[Vulnerability] = []

        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                suffix=".py",
                delete=False,
                encoding="utf-8",
            ) as tmp_file:
                tmp_file.write(source_code)
                tmp_path = tmp_file.name

            try:
                result = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "bandit",
                        "-f",
                        "json",
                        "-q",
                        tmp_path,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )

                # Bandit returns non-zero when issues are found
                if result.stdout.strip():
                    bandit_data = json.loads(result.stdout)
                    vulnerabilities = self.detector.parse_bandit_results(
                        bandit_data, file_name
                    )
            finally:
                os.unlink(tmp_path)

        except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
            # Bandit unavailable or failed — pattern scanner still works
            pass
        except OSError:
            pass

        return vulnerabilities

    def _record_scan(self, result: ScanResult) -> None:
        """Store scan metadata for trend visualization."""
        record = {
            "timestamp": datetime.now().isoformat(),
            "files_scanned": result.files_scanned,
            "total_vulnerabilities": len(result.vulnerabilities),
            "security_score": result.security_score,
            "severity_distribution": result.get_severity_counts(),
        }
        self._scan_history.append(record)

    def get_risk_distribution(self, result: ScanResult) -> dict[str, int]:
        """
        Get vulnerability counts grouped by severity.

        Args:
            result: Scan result to analyze.

        Returns:
            Dictionary mapping severity level to count.
        """
        return result.get_severity_counts()

    def get_category_breakdown(self, result: ScanResult) -> dict[str, int]:
        """
        Get vulnerability counts grouped by category.

        Args:
            result: Scan result to analyze.

        Returns:
            Dictionary mapping category name to count.
        """
        breakdown: dict[str, int] = {}
        for vuln in result.vulnerabilities:
            breakdown[vuln.category] = breakdown.get(vuln.category, 0) + 1
        return breakdown

    def validate_python_file(self, file_name: str) -> bool:
        """
        Check if uploaded file is a valid Python source file.

        Args:
            file_name: Name of the uploaded file.

        Returns:
            True if file has .py extension.
        """
        return Path(file_name).suffix.lower() == ".py"
