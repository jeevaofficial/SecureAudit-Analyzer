# SecureAudit Analyzer

A professional Python security code review and vulnerability assessment platform built with Streamlit. SecureAudit Analyzer performs automated static analysis on Python source code, detects common security vulnerabilities, integrates with Bandit, and generates comprehensive security reports.

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![Streamlit](https://img.shields.io/badge/Streamlit-1.28%2B-red)
![License](https://img.shields.io/badge/License-MIT-green)

---

## Features

- **File Upload** — Upload one or more Python (`.py`) source files for analysis
- **Pattern-Based Scanning** — Detects 8 vulnerability categories:
  - Hardcoded passwords and credentials
  - SQL injection vulnerabilities
  - Command injection risks
  - Weak authentication logic
  - Unsafe file handling
  - Dangerous imports
  - API key exposure
  - Missing input validation
- **Bandit Integration** — Industry-standard static analysis via Bandit
- **Severity Classification** — Critical, High, Medium, Low
- **Security Score** — Calculated score from 0 to 100
- **Interactive Dashboard** — Metrics, risk distribution, category breakdown, trends
- **Plotly Visualizations** — Pie charts, bar charts, gauge, and trend line charts
- **Report Exports** — Downloadable PDF, CSV, and JSON reports
- **Dark Cybersecurity UI** — Professional dark-themed interface

---

## Project Structure

```
SecureAudit-Analyzer/
├── app.py                          # Main Streamlit application
├── scanner/
│   ├── __init__.py
│   ├── code_scanner.py             # Scan orchestration & Bandit integration
│   └── vulnerability_detector.py   # Pattern detection & severity engine
├── reports/
│   ├── __init__.py
│   └── json_export.py              # JSON report generation
├── exports/
│   ├── __init__.py
│   └── report_manager.py           # Unified export management
├── utils/
│   ├── __init__.py
│   ├── pdf_generator.py            # PDF report generation
│   └── csv_export.py               # CSV export functionality
├── assets/
│   └── style.css                   # Dark cybersecurity theme
├── samples/
│   └── vulnerable_sample.py        # Sample file for testing
├── requirements.txt
└── README.md
```

---

## Installation

### Prerequisites

- Python 3.9 or higher
- pip (Python package manager)

### Setup

1. **Clone or download the project:**

   ```bash
   cd SecureAudit-Analyzer
   ```

2. **Create a virtual environment (recommended):**

   ```bash
   python -m venv venv

   # Windows
   venv\Scripts\activate

   # macOS / Linux
   source venv/bin/activate
   ```

3. **Install dependencies:**

   ```bash
   pip install -r requirements.txt
   ```

---

## Usage

### Start the Application

```bash
streamlit run app.py
```

The application opens in your default browser at `http://localhost:8501`.

### Running a Scan

1. Click **Browse files** or drag-and-drop `.py` files into the upload area
2. Click **Run Security Scan**
3. Review results in the **Dashboard**, **Findings**, and **Export Reports** tabs
4. Download reports in PDF, CSV, or JSON format

### Testing with Sample File

A sample vulnerable Python file is included for demonstration:

```bash
# Upload samples/vulnerable_sample.py through the web interface
```

---

## Security Score

The security score ranges from **0** (critical risk) to **100** (no issues found):

| Score Range | Rating        | Color  |
|-------------|---------------|--------|
| 80 – 100    | Excellent     | Green  |
| 60 – 79     | Good          | Cyan   |
| 40 – 59     | Needs Work    | Yellow |
| 0 – 39      | Critical Risk | Red    |

Severity weights applied during scoring:

| Severity | Penalty Weight |
|----------|----------------|
| Critical | 25             |
| High     | 15             |
| Medium   | 8              |
| Low      | 3              |

---

## Export Formats

| Format | Description                                      |
|--------|--------------------------------------------------|
| PDF    | Professional security assessment report          |
| CSV    | Spreadsheet-compatible vulnerability listing     |
| JSON   | Machine-readable output for CI/CD integration    |

---

## Architecture

The project follows **Object-Oriented Programming** principles:

| Class                  | Module                          | Responsibility                    |
|------------------------|---------------------------------|-----------------------------------|
| `VulnerabilityDetector`| `scanner/vulnerability_detector`| Pattern matching & classification |
| `CodeScanner`          | `scanner/code_scanner`          | Scan orchestration & Bandit       |
| `DashboardCharts`        | `app.py`                        | Plotly visualization builder      |
| `PDFReportGenerator`   | `utils/pdf_generator`           | PDF report creation               |
| `CSVExporter`          | `utils/csv_export`              | CSV export                        |
| `JSONExporter`         | `reports/json_export`           | JSON export                       |
| `ReportManager`        | `exports/report_manager`        | Unified export coordination       |

---

## Dependencies

| Package    | Purpose                              |
|------------|--------------------------------------|
| Streamlit  | Web application framework            |
| Plotly     | Interactive chart visualizations       |
| Pandas     | Data manipulation for findings table |
| Bandit     | Python static security analysis      |
| ReportLab  | PDF report generation                |

---

## Limitations

- Scans Python (`.py`) files only
- Pattern-based detection may produce false positives — review findings manually
- Bandit requires successful subprocess execution (falls back to pattern scanner if unavailable)
- Security score is heuristic-based, not a substitute for professional penetration testing

---

## License

This project is provided for educational and internship submission purposes.

---

## Author

**SecureAudit Analyzer** — Professional Cybersecurity Code Review Tool
