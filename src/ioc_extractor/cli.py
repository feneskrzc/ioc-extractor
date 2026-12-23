"""Command-line interface for ioc-extractor."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path
import sys
from typing import TextIO

from . import __version__
from .extractor import (
    IOC_TYPES,
    collect_input_files,
    extract_iocs,
    normalize_selected_types,
)
from .reporter import REPORT_FORMATS, format_report


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="ioc-extractor",
        description=(
            "Extract, validate, refang, and deduplicate Indicators of Compromise "
            "(IPv4, IPv6, URL, domain, MD5, SHA-1, SHA-256) from files or stdin."
        ),
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Input file(s), directory path(s) (with --recursive), or '-' for stdin.",
    )
    parser.add_argument(
        "-r",
        "--recursive",
        action="store_true",
        help="Recursively scan directories passed as input paths.",
    )
    parser.add_argument(
        "-t",
        "--types",
        action="append",
        metavar="TYPES",
        help=(
            "Comma-separated IOC types to extract. "
            f"Valid types: {', '.join(IOC_TYPES)}. Default: all."
        ),
    )
    parser.add_argument(
        "--no-refang",
        action="store_true",
        help="Disable automatic refanging of defanged IOCs (e.g., hxxp://, [.], (.), [:]).",
    )
    parser.add_argument(
        "--exclude-private",
        action="store_true",
        help="Exclude private, loopback, link-local, multicast, unspecified, and reserved IPs.",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=REPORT_FORMATS,
        default="text",
        help="Output report format (default: text).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Write the formatted report to a file instead of stdout.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _read_inputs(
    raw_paths: Sequence[str],
    *,
    recursive: bool,
    stdin: TextIO,
) -> tuple[str, list[str]]:
    """Read combined text and source labels from files, directories, and/or stdin."""
    chunks: list[str] = []
    sources: list[str] = []
    file_paths: list[Path] = []
    read_stdin = False

    if not raw_paths:
        if stdin.isatty():
            raise ValueError(
                "No input paths provided. Pass file paths, '-' for stdin, or pipe input."
            )
        read_stdin = True
    else:
        for item in raw_paths:
            if item == "-":
                read_stdin = True
            else:
                file_paths.append(Path(item))

    if file_paths:
        resolved_files = collect_input_files(file_paths, recursive=recursive)
        for file_path in resolved_files:
            chunks.append(file_path.read_text(encoding="utf-8", errors="replace"))
            sources.append(str(file_path))

    if read_stdin:
        chunks.append(stdin.read())
        sources.append("<stdin>")

    return "\n".join(chunks), sources


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Run the ioc-extractor CLI and return an exit status code."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr

    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        selected_types = normalize_selected_types(args.types)
    except ValueError as exc:
        print(f"Error: {exc}", file=err_stream)
        return 2

    try:
        combined_text, sources = _read_inputs(
            args.paths,
            recursive=args.recursive,
            stdin=in_stream,
        )
    except (IsADirectoryError, ValueError) as exc:
        print(f"Error: {exc}", file=err_stream)
        return 2
    except OSError as exc:
        print(f"Error: {exc}", file=err_stream)
        return 1

    report = extract_iocs(
        combined_text,
        types=selected_types,
        refang=not args.no_refang,
        exclude_private=args.exclude_private,
        sources=sources,
    )
    rendered = format_report(report, fmt=args.format)

    if args.output is not None:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"Error writing output file '{args.output}': {exc}", file=err_stream)
            return 1
    else:
        out_stream.write(rendered)

    return 0
