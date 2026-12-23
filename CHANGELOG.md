# Changelog

All notable changes to `ioc-extractor` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-24

### Added
- Offline IANA/ICANN root TLD reference set (`src/ioc_extractor/tlds.py`) with 1,454 ASCII and punycode TLDs and zero third-party runtime dependencies.
- Ambiguous file-extension guard (`AMBIGUOUS_FILE_EXTENSIONS`) for real IANA TLDs commonly seen as filenames in logs (`.py`, `.sh`, `.pl`, `.md`, `.zip`, `.mov`, `.rs`, `.so`, `.ml`, `.java`, `.cab`) while preserving valid domains extracted from explicit URLs.
- Programming-language namespace filtering for Java, .NET, Python, Android, and reverse-DNS JVM package tokens (e.g., `java.lang.*`, `javax.*`, `System.Net.*`, `System.Text.*`, `os.path.*`, `com.sun.*`, `org.apache.*`).
- Comprehensive regression tests for config/namespace/filename/build-number false positives, diverse IANA TLDs, and `--exclude-private` behavior with RFC 5737 / RFC 3849 documentation ranges.
- Local log analysis output patterns in `.gitignore` (`reports/`, `*.iocs.json`, `*.iocs.csv`, `*.local.log`).

### Changed
- Domain extraction now requires valid IANA root TLDs and supports punycode TLDs with internal hyphens.
- Updated `README.md` with offline IANA TLD validation details, `--exclude-private` RFC 5737/RFC 3849 behavior documentation, and an anonymized validation summary.

## [1.0.0] - 2026-12-23

### Added
- Initial release of `ioc-extractor` CLI tool with zero third-party runtime dependencies.
- Extraction, validation, refanging, and deduplication for IPv4, IPv6, URL, domain, MD5, SHA-1, and SHA-256 indicators.
- Support for recursive directory scanning, stdin input, `--types` filtering, `--no-refang`, `--exclude-private`, and `text`, `json`, and `csv` report formats.
