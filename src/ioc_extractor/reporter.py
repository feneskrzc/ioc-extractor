"""Structured report formatting (text, JSON, CSV) for extracted IOCs."""

from __future__ import annotations

import csv
import io
import json

from .extractor import IOCReport

REPORT_FORMATS: tuple[str, ...] = ("text", "json", "csv")


def format_text(report: IOCReport) -> str:
    """Render an IOCReport as a clean, human-readable text report."""
    lines: list[str] = [
        "IOC Extraction Report",
        "=====================",
        f"Sources: {', '.join(report.sources) if report.sources else 'none'}",
    ]

    counts = report.counts()
    counts_summary = ", ".join(f"{ioc_type}: {count}" for ioc_type, count in counts.items())
    lines.append(f"Total  : {report.total_count} indicator(s) ({counts_summary})")

    if report.total_count == 0:
        lines.append("")
        lines.append("No indicators found.")
        return "\n".join(lines) + "\n"

    for ioc_type in report.selected_types:
        values = report.indicators.get(ioc_type, [])
        if not values:
            continue
        lines.append("")
        lines.append(f"[{ioc_type.upper()}] ({len(values)})")
        for value in values:
            lines.append(f"  {value}")

    return "\n".join(lines) + "\n"


def format_json(report: IOCReport) -> str:
    """Render an IOCReport as pretty-printed JSON."""
    return json.dumps(report.to_dict(), indent=2) + "\n"


def format_csv(report: IOCReport) -> str:
    """Render an IOCReport as RFC 4180 CSV with columns: type,indicator."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["type", "indicator"])
    for ioc_type in report.selected_types:
        for value in report.indicators.get(ioc_type, []):
            writer.writerow([ioc_type, value])
    return buffer.getvalue()


def format_report(report: IOCReport, fmt: str = "text") -> str:
    """Format an IOCReport in the requested format ('text', 'json', or 'csv')."""
    normalized = fmt.strip().lower()
    if normalized == "text":
        return format_text(report)
    if normalized == "json":
        return format_json(report)
    if normalized == "csv":
        return format_csv(report)
    valid = ", ".join(REPORT_FORMATS)
    raise ValueError(f"Unsupported output format '{fmt}'. Valid formats: {valid}")
