"""
SecureAudit Analyzer - Main Application.

A professional Streamlit web application for secure code reviews
and vulnerability assessments on Python source code files.
"""

import sys
from pathlib import Path

# Ensure project root is on the Python path
PROJECT_ROOT = Path(__file__).parent
sys.path.insert(0, str(PROJECT_ROOT))

import json

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from exports.report_manager import ReportManager
from scanner.code_scanner import CodeScanner
from scanner.vulnerability_detector import ScanResult, SeverityLevel


# ---------------------------------------------------------------------------
# Page Configuration
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="SecureAudit Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ---------------------------------------------------------------------------
# Custom CSS Loader
# ---------------------------------------------------------------------------

def load_custom_css() -> None:
    """Load dark cybersecurity theme from assets/style.css."""
    css_path = PROJECT_ROOT / "assets" / "style.css"
    if css_path.exists():
        with open(css_path, encoding="utf-8") as f:
            st.markdown(f"<style>{f.read()}</style>", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Dashboard Chart Builder (OOP)
# ---------------------------------------------------------------------------

class DashboardCharts:
    """
    Builds Plotly visualizations for the security dashboard.

    Provides risk distribution, category breakdown, security score gauge,
    and vulnerability trend charts.
    """

    THEME_COLORS = {
        "Critical": "#FF1744",
        "High": "#FF6D00",
        "Medium": "#FFD600",
        "Low": "#00E676",
    }

    PLOTLY_TEMPLATE = "plotly_dark"
    BG_COLOR = "#1a2332"
    FONT_COLOR = "#e8edf5"

    @classmethod
    def _base_layout(cls) -> dict:
        """Common Plotly layout settings for dark theme."""
        return {
            "paper_bgcolor": cls.BG_COLOR,
            "plot_bgcolor": cls.BG_COLOR,
            "font": {"color": cls.FONT_COLOR, "family": "Inter, sans-serif"},
            "margin": {"t": 40, "b": 40, "l": 40, "r": 40},
        }

    @classmethod
    def risk_distribution_pie(cls, severity_counts: dict[str, int]) -> go.Figure:
        """
        Create pie chart showing vulnerability severity distribution.

        Args:
            severity_counts: Mapping of severity level to count.

        Returns:
            Plotly Figure object.
        """
        labels = []
        values = []
        colors = []

        for level in SeverityLevel:
            count = severity_counts.get(level.value, 0)
            if count > 0:
                labels.append(level.value)
                values.append(count)
                colors.append(cls.THEME_COLORS[level.value])

        if not values:
            labels = ["No Issues"]
            values = [1]
            colors = ["#00E676"]

        fig = go.Figure(data=[go.Pie(
            labels=labels,
            values=values,
            hole=0.45,
            marker=dict(colors=colors, line=dict(color="#0a0e17", width=2)),
            textinfo="label+value",
            textfont=dict(size=13),
        )])

        layout = cls._base_layout()
        layout["title"] = {"text": "Risk Distribution", "font": {"size": 16}}
        layout["showlegend"] = True
        layout["legend"] = {"orientation": "h", "y": -0.1}
        fig.update_layout(**layout)
        return fig

    @classmethod
    def category_bar_chart(cls, category_counts: dict[str, int]) -> go.Figure:
        """
        Create horizontal bar chart of vulnerabilities by category.

        Args:
            category_counts: Mapping of category name to count.

        Returns:
            Plotly Figure object.
        """
        if not category_counts:
            fig = go.Figure()
            fig.add_annotation(
                text="No vulnerabilities detected",
                xref="paper", yref="paper",
                x=0.5, y=0.5, showarrow=False,
                font=dict(size=16, color=cls.FONT_COLOR),
            )
            layout = cls._base_layout()
            layout["title"] = {"text": "Vulnerabilities by Category", "font": {"size": 16}}
            fig.update_layout(**layout)
            return fig

        sorted_items = sorted(category_counts.items(), key=lambda x: x[1], reverse=True)
        categories = [item[0] for item in sorted_items]
        counts = [item[1] for item in sorted_items]

        fig = go.Figure(data=[go.Bar(
            y=categories,
            x=counts,
            orientation="h",
            marker=dict(
                color=counts,
                colorscale=[[0, "#00B4D8"], [0.5, "#FF8C00"], [1, "#FF1744"]],
                line=dict(color="#0a0e17", width=1),
            ),
            text=counts,
            textposition="auto",
        )])

        layout = cls._base_layout()
        layout["title"] = {"text": "Vulnerabilities by Category", "font": {"size": 16}}
        layout["xaxis"] = {"title": "Count", "gridcolor": "#2a3a4f"}
        layout["yaxis"] = {"gridcolor": "#2a3a4f"}
        layout["height"] = max(300, len(categories) * 40 + 100)
        fig.update_layout(**layout)
        return fig

    @classmethod
    def security_score_gauge(cls, score: float) -> go.Figure:
        """
        Create gauge chart displaying the security score.

        Args:
            score: Security score from 0 to 100.

        Returns:
            Plotly Figure object.
        """
        # Color based on score range
        if score >= 80:
            bar_color = "#00E676"
        elif score >= 60:
            bar_color = "#00B4D8"
        elif score >= 40:
            bar_color = "#FFD600"
        else:
            bar_color = "#FF1744"

        fig = go.Figure(go.Indicator(
            mode="gauge+number",
            value=score,
            number={"font": {"size": 48, "color": bar_color}},
            title={"text": "Security Score", "font": {"size": 18, "color": cls.FONT_COLOR}},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": cls.FONT_COLOR},
                "bar": {"color": bar_color, "thickness": 0.3},
                "bgcolor": "#0a0e17",
                "borderwidth": 2,
                "bordercolor": "#2a3a4f",
                "steps": [
                    {"range": [0, 40], "color": "rgba(255, 23, 68, 0.2)"},
                    {"range": [40, 60], "color": "rgba(255, 214, 0, 0.2)"},
                    {"range": [60, 80], "color": "rgba(0, 180, 216, 0.2)"},
                    {"range": [80, 100], "color": "rgba(0, 230, 118, 0.2)"},
                ],
                "threshold": {
                    "line": {"color": bar_color, "width": 4},
                    "thickness": 0.8,
                    "value": score,
                },
            },
        ))

        layout = cls._base_layout()
        layout["height"] = 300
        fig.update_layout(**layout)
        return fig

    @classmethod
    def vulnerability_trend(cls, scan_history: list[dict]) -> go.Figure:
        """
        Create line chart showing vulnerability trends across scans.

        Args:
            scan_history: List of historical scan records.

        Returns:
            Plotly Figure object.
        """
        if len(scan_history) < 2:
            fig = go.Figure()
            fig.add_annotation(
                text="Run multiple scans to see trends",
                xref="paper", yref="paper",
                x=0.5, y=0.5, showarrow=False,
                font=dict(size=14, color=cls.FONT_COLOR),
            )
            layout = cls._base_layout()
            layout["title"] = {"text": "Vulnerability Trends", "font": {"size": 16}}
            layout["height"] = 300
            fig.update_layout(**layout)
            return fig

        df = pd.DataFrame(scan_history)
        df["scan_number"] = range(1, len(df) + 1)

        fig = go.Figure()

        fig.add_trace(go.Scatter(
            x=df["scan_number"],
            y=df["total_vulnerabilities"],
            mode="lines+markers",
            name="Total Vulnerabilities",
            line=dict(color="#FF1744", width=3),
            marker=dict(size=8),
        ))

        fig.add_trace(go.Scatter(
            x=df["scan_number"],
            y=df["security_score"],
            mode="lines+markers",
            name="Security Score",
            line=dict(color="#00E676", width=3),
            marker=dict(size=8),
            yaxis="y2",
        ))

        layout = cls._base_layout()
        layout["title"] = {"text": "Vulnerability Trends", "font": {"size": 16}}
        layout["xaxis"] = {"title": "Scan #", "gridcolor": "#2a3a4f"}
        layout["yaxis"] = {"title": "Vulnerabilities", "gridcolor": "#2a3a4f", "color": "#FF1744"}
        layout["yaxis2"] = {
            "title": "Security Score",
            "overlaying": "y",
            "side": "right",
            "gridcolor": "#2a3a4f",
            "color": "#00E676",
            "range": [0, 100],
        }
        layout["height"] = 350
        layout["legend"] = {"orientation": "h", "y": -0.15}
        fig.update_layout(**layout)
        return fig


# ---------------------------------------------------------------------------
# UI Components
# ---------------------------------------------------------------------------

def render_header() -> None:
    """Render the application header with branding."""
    st.markdown(
        """
        <div class="secureaudit-header">
            <h1>🛡️ SecureAudit Analyzer</h1>
            <p>Professional Python Security Code Review & Vulnerability Assessment Platform</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_sidebar() -> None:
    """Render sidebar with scan configuration and information."""
    with st.sidebar:
        st.markdown("## 🔍 Scanner Configuration")
        st.markdown("---")

        st.markdown("### Detection Categories")
        categories = [
            "🔑 Hardcoded Passwords",
            "💉 SQL Injection",
            "⚡ Command Injection",
            "🔐 Weak Authentication",
            "📁 Unsafe File Handling",
            "⚠️ Dangerous Imports",
            "🔓 API Key Exposure",
            "✅ Input Validation",
            "🔬 Bandit Analysis",
        ]
        for cat in categories:
            st.markdown(f"- {cat}")

        st.markdown("---")
        st.markdown("### Severity Levels")
        st.markdown(
            '<span class="severity-critical">CRITICAL</span> '
            '<span class="severity-high">HIGH</span> '
            '<span class="severity-medium">MEDIUM</span> '
            '<span class="severity-low">LOW</span>',
            unsafe_allow_html=True,
        )

        st.markdown("---")
        st.markdown(
            """
            <div class="info-box">
            <strong>How to use:</strong><br>
            1. Upload .py files<br>
            2. Click "Run Security Scan"<br>
            3. Review dashboard results<br>
            4. Download reports
            </div>
            """,
            unsafe_allow_html=True,
        )


def render_metrics(scan_result: ScanResult) -> None:
    """Render key metric cards on the dashboard."""
    severity_counts = scan_result.get_severity_counts()
    col1, col2, col3, col4, col5 = st.columns(5)

    with col1:
        st.metric("Files Scanned", scan_result.files_scanned)
    with col2:
        st.metric("Total Vulnerabilities", len(scan_result.vulnerabilities))
    with col3:
        st.metric("Critical", severity_counts.get("Critical", 0))
    with col4:
        st.metric("High", severity_counts.get("High", 0))
    with col5:
        st.metric("Security Score", f"{scan_result.security_score}/100")


def render_dashboard(scan_result: ScanResult, scanner: CodeScanner) -> None:
    """
    Render the full security dashboard with charts and findings.

    Args:
        scan_result: Results from the latest scan.
        scanner: CodeScanner instance for history data.
    """
    render_metrics(scan_result)

    st.markdown("---")

    # Charts row
    col_left, col_right = st.columns(2)

    with col_left:
        severity_counts = scan_result.get_severity_counts()
        fig_pie = DashboardCharts.risk_distribution_pie(severity_counts)
        st.plotly_chart(fig_pie, use_container_width=True)

    with col_right:
        fig_gauge = DashboardCharts.security_score_gauge(scan_result.security_score)
        st.plotly_chart(fig_gauge, use_container_width=True)

    # Category breakdown and trends
    col_cat, col_trend = st.columns(2)

    with col_cat:
        category_counts = scanner.get_category_breakdown(scan_result)
        fig_bar = DashboardCharts.category_bar_chart(category_counts)
        st.plotly_chart(fig_bar, use_container_width=True)

    with col_trend:
        fig_trend = DashboardCharts.vulnerability_trend(scanner.scan_history)
        st.plotly_chart(fig_trend, use_container_width=True)


def render_findings_table(scan_result: ScanResult) -> None:
    """
    Render detailed vulnerability findings in a sortable table.

    Args:
        scan_result: Results containing vulnerability list.
    """
    st.markdown("### 📋 Detailed Findings")

    if not scan_result.vulnerabilities:
        st.success("✅ No vulnerabilities detected. Your code appears secure!")
        return

    # Build DataFrame for display
    records = []
    for vuln in scan_result.vulnerabilities:
        records.append({
            "Severity": vuln.severity.value,
            "Category": vuln.category,
            "Title": vuln.title,
            "File": vuln.file_name,
            "Line": vuln.line_number,
            "Description": vuln.description,
            "Recommendation": vuln.recommendation,
            "Source": vuln.source,
        })

    df = pd.DataFrame(records)

    # Severity filter
    severity_filter = st.multiselect(
        "Filter by Severity",
        options=["Critical", "High", "Medium", "Low"],
        default=["Critical", "High", "Medium", "Low"],
    )

    if severity_filter:
        df = df[df["Severity"].isin(severity_filter)]

    st.dataframe(df, use_container_width=True, height=400)

    # Expandable detail view for each finding
    st.markdown("### 🔎 Finding Details")
    severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    sorted_vulns = sorted(
        scan_result.vulnerabilities,
        key=lambda v: severity_order.get(v.severity.value, 4),
    )

    for i, vuln in enumerate(sorted_vulns, 1):
        if severity_filter and vuln.severity.value not in severity_filter:
            continue

        badge_class = f"severity-{vuln.severity.value.lower()}"
        with st.expander(
            f"#{i} [{vuln.severity.value}] {vuln.title} — {vuln.file_name}:{vuln.line_number}"
        ):
            st.markdown(
                f'<span class="{badge_class}">{vuln.severity.value}</span> '
                f"**{vuln.category}**",
                unsafe_allow_html=True,
            )
            st.markdown(f"**Description:** {vuln.description}")
            if vuln.code_snippet:
                st.code(vuln.code_snippet, language="python")
            st.markdown(f"**Recommendation:** {vuln.recommendation}")
            st.markdown(f"**Source:** {vuln.source}")


def render_export_section(scan_result: ScanResult) -> None:
    """
    Render download buttons for PDF, CSV, and JSON exports.

    Args:
        scan_result: Scan results to export.
    """
    st.markdown("### 📥 Export Reports")

    report_manager = ReportManager()
    exports = report_manager.get_all_exports(scan_result)

    col1, col2, col3 = st.columns(3)

    with col1:
        st.download_button(
            label="📄 Download PDF Report",
            data=exports["pdf"]["data"],
            file_name=exports["pdf"]["filename"],
            mime=exports["pdf"]["mime"],
            use_container_width=True,
        )

    with col2:
        st.download_button(
            label="📊 Download CSV Export",
            data=exports["csv"]["data"],
            file_name=exports["csv"]["filename"],
            mime=exports["csv"]["mime"],
            use_container_width=True,
        )

    with col3:
        st.download_button(
            label="📋 Download JSON Export",
            data=exports["json"]["data"],
            file_name=exports["json"]["filename"],
            mime=exports["json"]["mime"],
            use_container_width=True,
        )


# ---------------------------------------------------------------------------
# Main Application Entry Point
# ---------------------------------------------------------------------------

def main() -> None:
    """Main application entry point."""
    load_custom_css()
    render_header()
    render_sidebar()

    # Initialize session state
    if "scanner" not in st.session_state:
        st.session_state.scanner = CodeScanner()
    if "scan_result" not in st.session_state:
        st.session_state.scan_result = None

    scanner: CodeScanner = st.session_state.scanner

    # File upload section
    st.markdown("## 📂 Upload Python Source Files")
    uploaded_files = st.file_uploader(
        "Select one or more .py files to scan",
        type=["py"],
        accept_multiple_files=True,
        help="Upload Python source code files for security analysis",
    )

    col_scan, col_clear = st.columns([1, 1])

    with col_scan:
        scan_clicked = st.button(
            "🔍 Run Security Scan",
            type="primary",
            use_container_width=True,
            disabled=not uploaded_files,
        )

    with col_clear:
        if st.button("🗑️ Clear Results", use_container_width=True):
            st.session_state.scan_result = None
            st.rerun()

    # Execute scan
    if scan_clicked and uploaded_files:
        with st.spinner("🔬 Running security analysis... This may take a moment."):
            files_to_scan = []
            for uploaded in uploaded_files:
                if scanner.validate_python_file(uploaded.name):
                    content = uploaded.read().decode("utf-8", errors="replace")
                    files_to_scan.append((uploaded.name, content))
                else:
                    st.warning(f"Skipped non-Python file: {uploaded.name}")

            if files_to_scan:
                result = scanner.scan_files(files_to_scan)
                st.session_state.scan_result = result
                st.success(
                    f"✅ Scan complete! Found {len(result.vulnerabilities)} "
                    f"vulnerabilities across {result.files_scanned} file(s). "
                    f"Security Score: {result.security_score}/100"
                )

    # Display results
    scan_result: ScanResult | None = st.session_state.scan_result

    if scan_result:
        st.markdown("---")
        st.markdown("## 📊 Security Dashboard")

        tab_dashboard, tab_findings, tab_export = st.tabs(
            ["Dashboard", "Findings", "Export Reports"]
        )

        with tab_dashboard:
            render_dashboard(scan_result, scanner)

        with tab_findings:
            render_findings_table(scan_result)

        with tab_export:
            render_export_section(scan_result)
    else:
        # Welcome state
        st.markdown(
            """
            <div class="info-box">
            <h3>Welcome to SecureAudit Analyzer</h3>
            <p>Upload Python source code files above and click <strong>Run Security Scan</strong>
            to begin your security assessment.</p>
            <p>This tool scans for:</p>
            <ul>
                <li>Hardcoded passwords and API keys</li>
                <li>SQL and command injection vulnerabilities</li>
                <li>Weak authentication patterns</li>
                <li>Unsafe file handling and dangerous imports</li>
                <li>Missing input validation</li>
            </ul>
            <p>Results include severity classification, security scoring, and downloadable reports.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )


if __name__ == "__main__":
    main()
