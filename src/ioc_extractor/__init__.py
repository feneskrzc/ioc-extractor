"""ioc_extractor: Extract, validate, refang, and deduplicate IOCs from logs and text."""

from __future__ import annotations

__version__ = "1.0.0"

from .extractor import (
    FILE_EXTENSION_EXCLUSIONS,
    IOC_TYPES,
    IOCReport,
    collect_input_files,
    extract_from_files,
    extract_iocs,
    normalize_selected_types,
    refang_text,
)
from .reporter import (
    REPORT_FORMATS,
    format_csv,
    format_json,
    format_report,
    format_text,
)

__all__ = [
    "FILE_EXTENSION_EXCLUSIONS",
    "IOC_TYPES",
    "IOCReport",
    "REPORT_FORMATS",
    "__version__",
    "collect_input_files",
    "extract_from_files",
    "extract_iocs",
    "format_csv",
    "format_json",
    "format_report",
    "format_text",
    "normalize_selected_types",
    "refang_text",
]
