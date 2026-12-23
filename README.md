# ioc-extractor

[![CI](https://img.shields.io/github/actions/workflow/status/feneskrzc/ioc-extractor/ci.yml?branch=main&label=CI)](https://github.com/feneskrzc/ioc-extractor/actions/workflows/ci.yml)
[![Python Version](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Ffeneskrzc%2Fioc-extractor%2Fmain%2Fpyproject.toml)](https://github.com/feneskrzc/ioc-extractor/blob/main/pyproject.toml)
[![License](https://img.shields.io/github/license/feneskrzc/ioc-extractor)](https://github.com/feneskrzc/ioc-extractor/blob/main/LICENSE)
[![Latest Release](https://img.shields.io/github/v/release/feneskrzc/ioc-extractor)](https://github.com/feneskrzc/ioc-extractor/releases/latest)

A lightweight, zero-dependency Python 3.11+ CLI tool to extract, validate, refang, and deduplicate **Indicators of Compromise (IOCs)** from security logs, incident notes, directories, and standard input.

## Authorized & Ethical Use Notice

This tool is intended strictly for defensive security operations, threat intelligence triage, incident response, digital forensics (DFIR), and authorized security analysis. Only analyze logs, files, and systems that you own or have explicit permission to inspect. All sample data included in this repository uses synthetic hashes, RFC 2606 example domains, RFC 5737 TEST-NET IPv4 ranges, and RFC 3849 documentation IPv6 addresses.

## Features

- **Zero external runtime dependencies**: Built exclusively on the Python 3.11+ standard library.
- **Strict IOC extraction & validation**:
  - **IPv4 (`ipv4`)**: Validated via `ipaddress.IPv4Address`; rejects invalid octets (e.g., `999.1.2.3`), leading zeros, and dotted version numbers (e.g., `1.2.3.4.5`).
  - **IPv6 (`ipv6`)**: Validated via `ipaddress.IPv6Address`; supports bracketed (`[2001:db8::1]`), compressed, and expanded forms, and canonicalizes via `str(IPv6Address(...))` for accurate deduplication.
  - **URL (`url`)**: Extracts `http://`, `https://`, and `ftp://` URLs with smart trailing punctuation trimming (handling quotes, commas, periods, and unbalanced brackets/parentheses).
  - **Domain (`domain`)**: Extracts standalone domains and domains embedded in URLs, normalizes to lowercase, deduplicates, and validates the final label against an **offline IANA/ICANN root TLD reference set** (`src/ioc_extractor/tlds.py`, 1,454 ASCII & punycode TLDs with zero runtime dependencies). Combines offline TLD validation with an ambiguous file-extension guard (`.py`, `.sh`, `.pl`, `.md`, `.zip`, `.mov`, `.rs`, `.so`, `.ml`, `.java`, `.cab`) and programming-language namespace filtering (`java.*`, `javax.*`, `System.*`, `os.path.*`, `org.apache.*`, `com.sun.*`) to suppress common log false positives such as `app.config`, `web.config`, `java.lang.Object`, `System.Text.Json`, `os.path.join`, and `README.md`, while preserving valid domains found in explicit URLs.
  - **File Hashes (`md5`, `sha1`, `sha256`)**: Enforces strict alphanumeric boundaries so SHA-256 hashes never match as SHA-1 or MD5, normalized to lowercase and deduplicated.
- **Automatic defang refanging**: Handles `hxxp://`, `hxxps://`, `[.]`, `(.)`, `[:]`, and related notations by default, with `--no-refang` to disable.
- **Flexible filtering & input**: Filter by IOC type (`--types`), exclude private/loopback/link-local/unspecified/multicast/reserved IPs (`--exclude-private`), scan directories recursively (`--recursive`), or read from stdin (`-` or piped input).
- **Structured reporting**: Export clean `text`, `json`, or `csv` reports to stdout or a file (`--output`).

> **Note on `--exclude-private`:** This flag filters RFC 1918 private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT (`100.64.0.0/10`), ULA (`fc00::/7`), loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0/8`, `::`), multicast (`224.0.0.0/4`, `ff00::/8`), and reserved ranges, while intentionally preserving **RFC 5737** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and **RFC 3849** (`2001:db8::/32`) documentation ranges so lab, training, and test fixtures work consistently.

## Validation Summary

Domain extraction and false-positive filtering have been validated offline against synthetic security logs, anonymized Windows/Java/.NET/Python runtime trace tokens, and automated regression tests covering non-IANA config/file tokens (`app.config`, `web.config`, `10.0.19045.4529`), programming namespaces (`java.lang.Object`, `javax.crypto.Cipher`, `System.Text.Json`, `System.Net.Http.HttpClient`, `os.path.join`), ambiguous file extensions (`my_script.py`, `archive.zip`, `README.md`), and legitimate domains across diverse IANA TLDs.

## Installation

Requires **Python 3.11 or newer**.

```bash
git clone https://github.com/feneskrzc/ioc-extractor.git
cd ioc-extractor
pip install -e .
```

You can also run directly without installing via `PYTHONPATH=src python -m ioc_extractor ...`.

## CLI Usage

```bash
ioc-extractor --help
```

### Extract all IOCs from a log file (text report)

```bash
ioc-extractor examples/sample_security.log
```

Example output:

```text
IOC Extraction Report
=====================
Sources: examples/sample_security.log
Total  : 22 indicator(s) (ipv4: 6, ipv6: 4, url: 5, domain: 4, md5: 1, sha1: 1, sha256: 1)

[IPV4] (6)
  10.0.0.25
  127.0.0.1
  192.0.2.15
  192.168.1.40
  198.51.100.42
  203.0.113.42

[IPV6] (4)
  ::1
  2001:db8::1
  2001:db8:85a3::8a2e:370:7334
  fe80::1

[URL] (5)
  ftp://files.example.org/pub/drop.tar.gz
  http://drop.example.org/payload.bin
  http://updates.example.net/pkg/agent.zip
  https://c2.example.com/beacon?id=alpha01
  https://c2.example.com/stage1/check

[DOMAIN] (4)
  c2.example.com
  drop.example.org
  files.example.org
  updates.example.net

[MD5] (1)
  6b7053944681f9b77697ae85dec5b484

[SHA1] (1)
  670e4b9614b3ecf73a96672aa61fa6c5c4312c50

[SHA256] (1)
  74bb7db23deb06c35c5cc4433dba32cd95a7f08d2dbc0efd243e86870f75db34
```

### Filter by IOC types and exclude private/local IP addresses

```bash
ioc-extractor examples/sample_security.log --exclude-private --types ipv4,ipv6,domain
```

Example output:

```text
IOC Extraction Report
=====================
Sources: examples/sample_security.log
Total  : 9 indicator(s) (ipv4: 3, ipv6: 2, domain: 4)

[IPV4] (3)
  192.0.2.15
  198.51.100.42
  203.0.113.42

[IPV6] (2)
  2001:db8::1
  2001:db8:85a3::8a2e:370:7334

[DOMAIN] (4)
  c2.example.com
  drop.example.org
  files.example.org
  updates.example.net
```

### Export to CSV or JSON

```bash
ioc-extractor examples/sample_security.log --exclude-private --types ipv4,sha256 --format csv
```

```csv
type,indicator
ipv4,192.0.2.15
ipv4,198.51.100.42
ipv4,203.0.113.42
sha256,74bb7db23deb06c35c5cc4433dba32cd95a7f08d2dbc0efd243e86870f75db34
```

Write a JSON report to disk:

```bash
ioc-extractor examples/sample_security.log --format json --output iocs.json
```

### Scan a directory recursively or read from stdin

```bash
# Recursively scan a folder of logs
ioc-extractor ./logs --recursive --exclude-private --format json

# Read from standard input (explicit '-' or piped)
cat examples/sample_security.log | ioc-extractor - --types url,domain

# Disable refanging of defanged indicators
ioc-extractor examples/sample_security.log --no-refang
```

## CLI Options Reference

| Flag | Description |
| --- | --- |
| `paths` | One or more files, directories (with `--recursive`), or `-` for stdin |
| `-r`, `--recursive` | Recursively scan directories passed as input paths |
| `-t`, `--types TYPES` | Comma-separated IOC types (`ipv4,ipv6,url,domain,md5,sha1,sha256`) |
| `--no-refang` | Disable automatic refanging of defanged IOCs |
| `--exclude-private` | Exclude private, loopback, link-local, multicast, unspecified, and reserved IPs |
| `-f`, `--format {text,json,csv}` | Output report format (default: `text`) |
| `-o`, `--output FILE` | Write output report to a file instead of stdout |
| `-V`, `--version` | Show version and exit |

## Testing

All tests run 100% locally against synthetic fixtures with zero external network calls:

```bash
python -m unittest discover -s tests -v
```

## Project Structure

```text
ioc-extractor/
├── .github/
│   └── workflows/
│       └── ci.yml
├── examples/
│   └── sample_security.log
├── src/
│   └── ioc_extractor/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py
│       ├── extractor.py
│       ├── reporter.py
│       └── tlds.py
├── tests/
│   ├── __init__.py
│   ├── test_cli_and_reporting.py
│   └── test_extractor.py
├── .gitignore
├── CHANGELOG.md
├── LICENSE
├── README.md
├── pyproject.toml
└── requirements.txt
```

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.
