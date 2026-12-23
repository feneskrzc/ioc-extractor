"""Core IOC extraction, refanging, validation, and deduplication logic."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
import ipaddress
from pathlib import Path
import re
from urllib.parse import urlsplit, urlunsplit

from .tlds import AMBIGUOUS_FILE_EXTENSIONS, IANA_TLDS

IOC_TYPES: tuple[str, ...] = (
    "ipv4",
    "ipv6",
    "url",
    "domain",
    "md5",
    "sha1",
    "sha256",
)

# Backwards-compatible alias for the ambiguous IANA TLD / file-extension guard.
FILE_EXTENSION_EXCLUSIONS: frozenset[str] = AMBIGUOUS_FILE_EXTENSIONS

# Programming-language namespace prefixes that should not be extracted as bare
# domains even when the final label happens to be a valid IANA TLD (e.g.,
# System.Net, System.IO, System.Data, java.util.Map, org.apache.commons.io).
_NAMESPACE_ROOT_PREFIXES: frozenset[str] = frozenset({"javax"})

_NAMESPACE_TWO_LABEL_PREFIXES: frozenset[tuple[str, str]] = frozenset(
    {
        # Java / JDK standard library namespaces
        ("java", "applet"),
        ("java", "awt"),
        ("java", "beans"),
        ("java", "io"),
        ("java", "lang"),
        ("java", "math"),
        ("java", "net"),
        ("java", "nio"),
        ("java", "rmi"),
        ("java", "security"),
        ("java", "sql"),
        ("java", "text"),
        ("java", "time"),
        ("java", "util"),
        ("jdk", "internal"),
        ("sun", "misc"),
        ("sun", "net"),
        ("sun", "nio"),
        ("sun", "reflect"),
        ("sun", "security"),
        # .NET / C# namespaces
        ("system", "collections"),
        ("system", "componentmodel"),
        ("system", "configuration"),
        ("system", "data"),
        ("system", "diagnostics"),
        ("system", "drawing"),
        ("system", "globalization"),
        ("system", "io"),
        ("system", "linq"),
        ("system", "management"),
        ("system", "net"),
        ("system", "reflection"),
        ("system", "runtime"),
        ("system", "security"),
        ("system", "serviceprocess"),
        ("system", "text"),
        ("system", "threading"),
        ("system", "web"),
        ("system", "windows"),
        ("system", "xml"),
        ("microsoft", "aspnetcore"),
        ("microsoft", "csharp"),
        ("microsoft", "extensions"),
        ("microsoft", "visualbasic"),
        ("microsoft", "win32"),
        # Python standard library namespaces
        ("os", "path"),
        ("os", "environ"),
        ("sys", "path"),
        ("urllib", "parse"),
        ("urllib", "request"),
        ("http", "client"),
        ("logging", "handlers"),
        ("collections", "abc"),
        ("concurrent", "futures"),
        ("importlib", "metadata"),
        # Android namespaces
        ("android", "app"),
        ("android", "content"),
        ("android", "net"),
        ("android", "os"),
        ("android", "security"),
        ("android", "util"),
        ("android", "view"),
        ("android", "widget"),
    }
)

# Reverse-DNS JVM package prefixes (matched only for 3+ labels).
_REVERSE_DNS_NAMESPACE_PREFIXES: frozenset[tuple[str, str]] = frozenset(
    {
        ("com", "fasterxml"),
        ("com", "oracle"),
        ("com", "sun"),
        ("net", "sf"),
        ("org", "apache"),
        ("org", "junit"),
        ("org", "slf4j"),
        ("org", "springframework"),
    }
)

# Private, loopback, link-local, multicast, unspecified, and reserved ranges.
# RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and RFC 3849 (2001:db8::/32)
# documentation blocks are intentionally NOT treated as RFC 1918 / local private space
# so test and example fixtures work consistently across Python versions.
_EXCLUDED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)

_EXCLUDED_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("ff00::/8"),
)

# Refanging patterns
_REFANG_DOT_RE = re.compile(r"\[(?:\.|dot)\]|\((?:\.|dot)\)|\{\.\}", re.IGNORECASE)
_REFANG_SCHEME_SEP_RE = re.compile(r"\[://\]")
_REFANG_COLON_RE = re.compile(r"\[:\]|\(:\)")
_REFANG_HXXPS_RE = re.compile(r"\bhxxps(?=://)", re.IGNORECASE)
_REFANG_HXXP_RE = re.compile(r"\bhxxp(?=://)", re.IGNORECASE)
_REFANG_FXP_RE = re.compile(r"\bfxp(?=://)", re.IGNORECASE)

# Extraction patterns
_IPV4_RE = re.compile(
    r"(?<![0-9A-Za-z.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Za-z]|\.[0-9A-Za-z])"
)
_IPV6_BRACKETED_RE = re.compile(
    r"\[([0-9A-Fa-f:]+(?:\.\d{1,3}){0,3})(?:%[0-9A-Za-z._-]+)?\]"
)
_IPV6_UNBRACKETED_RE = re.compile(
    r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:\.\d{1,3}){0,3}(?![0-9A-Za-z:])"
)
_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`{}\\|^]+", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"(?<![0-9A-Za-z._-])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9](?:[A-Za-z0-9-]{0,57}[A-Za-z0-9])?)"
    r"(?![0-9A-Za-z_-]|\.[0-9A-Za-z])",
    re.IGNORECASE,
)
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$")

_SHA256_RE = re.compile(r"(?<![0-9A-Za-z])([0-9A-Fa-f]{64})(?![0-9A-Za-z])")
_SHA1_RE = re.compile(r"(?<![0-9A-Za-z])([0-9A-Fa-f]{40})(?![0-9A-Za-z])")
_MD5_RE = re.compile(r"(?<![0-9A-Za-z])([0-9A-Fa-f]{32})(?![0-9A-Za-z])")

_URL_TRAILING_STRIP = ".,;:'\"!?"


@dataclass(frozen=True)
class IOCReport:
    """Structured container for extracted and deduplicated IOCs."""

    indicators: dict[str, list[str]]
    sources: list[str]
    selected_types: tuple[str, ...]
    refanged: bool = True
    exclude_private: bool = False

    @property
    def total_count(self) -> int:
        """Return the total number of unique indicators across all selected types."""
        return sum(len(self.indicators.get(ioc_type, [])) for ioc_type in self.selected_types)

    def counts(self) -> dict[str, int]:
        """Return per-type indicator counts for all selected types."""
        return {
            ioc_type: len(self.indicators.get(ioc_type, []))
            for ioc_type in self.selected_types
        }

    def to_dict(self) -> dict[str, object]:
        """Convert the report to a JSON-serializable dictionary."""
        return {
            "sources": list(self.sources),
            "options": {
                "types": list(self.selected_types),
                "refang": self.refanged,
                "exclude_private": self.exclude_private,
            },
            "summary": {
                "total": self.total_count,
                "counts": self.counts(),
            },
            "indicators": {
                ioc_type: list(self.indicators.get(ioc_type, []))
                for ioc_type in self.selected_types
            },
        }


def normalize_selected_types(types: Iterable[str] | None) -> tuple[str, ...]:
    """Validate and normalize requested IOC types while preserving canonical order."""
    if types is None:
        return IOC_TYPES

    requested: set[str] = set()
    for raw in types:
        for part in raw.split(","):
            cleaned = part.strip().lower()
            if cleaned:
                requested.add(cleaned)

    if not requested:
        raise ValueError("At least one IOC type must be specified.")

    unknown = sorted(requested - set(IOC_TYPES))
    if unknown:
        valid = ", ".join(IOC_TYPES)
        raise ValueError(
            f"Unsupported IOC type(s): {', '.join(unknown)}. Valid types: {valid}"
        )

    return tuple(ioc_type for ioc_type in IOC_TYPES if ioc_type in requested)


def refang_text(text: str) -> str:
    """Convert common defanged indicator notations back into standard form."""
    result = _REFANG_DOT_RE.sub(".", text)
    result = _REFANG_SCHEME_SEP_RE.sub("://", result)
    result = _REFANG_COLON_RE.sub(":", result)
    result = _REFANG_HXXPS_RE.sub("https", result)
    result = _REFANG_HXXP_RE.sub("http", result)
    result = _REFANG_FXP_RE.sub("ftp", result)
    return result


def _is_private_or_reserved_ipv4(ip: ipaddress.IPv4Address) -> bool:
    return any(ip in network for network in _EXCLUDED_IPV4_NETWORKS)


def _is_private_or_reserved_ipv6(ip: ipaddress.IPv6Address) -> bool:
    if ip.ipv4_mapped is not None and _is_private_or_reserved_ipv4(ip.ipv4_mapped):
        return True
    if any(ip in network for network in _EXCLUDED_IPV6_NETWORKS):
        return True
    return (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
    )


def _extract_ipv4(text: str, *, exclude_private: bool) -> set[str]:
    results: set[str] = set()
    for match in _IPV4_RE.finditer(text):
        candidate = match.group(0)
        try:
            ip = ipaddress.IPv4Address(candidate)
        except ValueError:
            continue
        if exclude_private and _is_private_or_reserved_ipv4(ip):
            continue
        results.add(str(ip))
    return results


def _parse_ipv6_candidate(raw: str) -> ipaddress.IPv6Address | None:
    candidate = raw
    if ":" not in candidate or not any(ch in "0123456789abcdefABCDEF" for ch in candidate):
        return None
    if candidate.endswith(":") and not candidate.endswith("::"):
        candidate = candidate[:-1]
    try:
        return ipaddress.IPv6Address(candidate)
    except ValueError:
        return None


def _extract_ipv6(text: str, *, exclude_private: bool) -> set[str]:
    results: set[str] = set()

    for match in _IPV6_BRACKETED_RE.finditer(text):
        ip = _parse_ipv6_candidate(match.group(1))
        if ip is not None:
            if not (exclude_private and _is_private_or_reserved_ipv6(ip)):
                results.add(str(ip))

    for match in _IPV6_UNBRACKETED_RE.finditer(text):
        ip = _parse_ipv6_candidate(match.group(0))
        if ip is not None:
            if not (exclude_private and _is_private_or_reserved_ipv6(ip)):
                results.add(str(ip))

    return results


def _is_programming_namespace(labels: Sequence[str]) -> bool:
    if len(labels) < 2:
        return False
    first, second = labels[0], labels[1]
    if first in _NAMESPACE_ROOT_PREFIXES:
        return True
    if (first, second) in _NAMESPACE_TWO_LABEL_PREFIXES:
        return True
    if len(labels) >= 3 and (first, second) in _REVERSE_DNS_NAMESPACE_PREFIXES:
        return True
    return False


def _is_valid_domain(candidate: str, *, from_url: bool = False) -> bool:
    domain = candidate.lower().rstrip(".")
    if not domain or len(domain) > 253:
        return False

    try:
        ipaddress.IPv4Address(domain)
        return False
    except ValueError:
        pass

    labels = domain.split(".")
    if len(labels) < 2:
        return False

    tld = labels[-1]
    if not _TLD_RE.match(tld) or tld not in IANA_TLDS:
        return False

    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            return False

    if not from_url:
        if tld in AMBIGUOUS_FILE_EXTENSIONS:
            return False
        if _is_programming_namespace(labels):
            return False

    return True


def _is_valid_url_host(host: str) -> bool:
    lowered = host.lower()
    if lowered == "localhost":
        return True
    try:
        ipaddress.ip_address(lowered)
        return True
    except ValueError:
        return _is_valid_domain(lowered, from_url=True)


def _clean_and_normalize_url(raw_url: str) -> tuple[str, str] | None:
    """Clean trailing punctuation, validate URL structure, and return (normalized_url, host)."""
    url = raw_url
    while url:
        if url[-1] in _URL_TRAILING_STRIP:
            url = url[:-1]
        elif url[-1] == ")" and url.count(")") > url.count("("):
            url = url[:-1]
        elif url[-1] == "]" and url.count("]") > url.count("["):
            url = url[:-1]
        else:
            break

    try:
        parsed = urlsplit(url)
    except ValueError:
        return None

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https", "ftp"}:
        return None

    host = parsed.hostname
    if not host or not _is_valid_url_host(host):
        return None

    try:
        port = parsed.port
    except ValueError:
        return None

    lowered_host = host.lower()
    if ":" in lowered_host:
        lowered_host = str(ipaddress.IPv6Address(lowered_host))
        host_display = f"[{lowered_host}]"
    else:
        host_display = lowered_host

    netloc_parts: list[str] = []
    if parsed.username is not None:
        if parsed.password is not None:
            netloc_parts.append(f"{parsed.username}:{parsed.password}@")
        else:
            netloc_parts.append(f"{parsed.username}@")
    netloc_parts.append(host_display)
    if port is not None:
        netloc_parts.append(f":{port}")

    normalized = urlunsplit(
        (scheme, "".join(netloc_parts), parsed.path, parsed.query, parsed.fragment)
    )
    return normalized, lowered_host


def _extract_urls_and_url_domains(text: str) -> tuple[set[str], set[str], str]:
    """Extract URLs, domains found in URL hostnames, and text with URL spans masked."""
    urls: set[str] = set()
    url_domains: set[str] = set()
    masked_parts: list[str] = []
    last_idx = 0

    for match in _URL_RE.finditer(text):
        cleaned = _clean_and_normalize_url(match.group(0))
        if cleaned is None:
            continue
        normalized_url, host = cleaned
        urls.add(normalized_url)
        if _is_valid_domain(host, from_url=True):
            url_domains.add(host)

        # Mask the matched URL span so URL paths/queries do not produce bogus domains.
        masked_parts.append(text[last_idx : match.start()])
        masked_parts.append(" ")
        last_idx = match.end()

    masked_parts.append(text[last_idx:])
    return urls, url_domains, "".join(masked_parts)


def _extract_domains(text_without_urls: str, url_domains: set[str]) -> set[str]:
    domains: set[str] = set(url_domains)
    for match in _DOMAIN_RE.finditer(text_without_urls):
        candidate = match.group(0).lower()
        if _is_valid_domain(candidate):
            domains.add(candidate)
    return domains


def _extract_hashes(text: str, pattern: re.Pattern[str]) -> set[str]:
    return {match.group(1).lower() for match in pattern.finditer(text)}


def extract_iocs(
    text: str,
    *,
    types: Iterable[str] | None = None,
    refang: bool = True,
    exclude_private: bool = False,
    sources: Sequence[str] | None = None,
) -> IOCReport:
    """Extract, validate, and deduplicate IOCs from a text string."""
    selected = normalize_selected_types(types)
    selected_set = set(selected)
    processed = refang_text(text) if refang else text

    indicators: dict[str, list[str]] = {}

    if "ipv4" in selected_set:
        indicators["ipv4"] = sorted(
            _extract_ipv4(processed, exclude_private=exclude_private),
            key=ipaddress.IPv4Address,
        )

    if "ipv6" in selected_set:
        indicators["ipv6"] = sorted(
            _extract_ipv6(processed, exclude_private=exclude_private),
            key=ipaddress.IPv6Address,
        )

    urls: set[str] = set()
    url_domains: set[str] = set()
    masked_for_domains = processed
    if "url" in selected_set or "domain" in selected_set:
        urls, url_domains, masked_for_domains = _extract_urls_and_url_domains(processed)

    if "url" in selected_set:
        indicators["url"] = sorted(urls)

    if "domain" in selected_set:
        indicators["domain"] = sorted(_extract_domains(masked_for_domains, url_domains))

    if "md5" in selected_set:
        indicators["md5"] = sorted(_extract_hashes(processed, _MD5_RE))

    if "sha1" in selected_set:
        indicators["sha1"] = sorted(_extract_hashes(processed, _SHA1_RE))

    if "sha256" in selected_set:
        indicators["sha256"] = sorted(_extract_hashes(processed, _SHA256_RE))

    return IOCReport(
        indicators=indicators,
        sources=list(sources) if sources is not None else ["<memory>"],
        selected_types=selected,
        refanged=refang,
        exclude_private=exclude_private,
    )


def collect_input_files(paths: Sequence[Path], *, recursive: bool = False) -> list[Path]:
    """Resolve input file and directory paths into a sorted, deduplicated list of files."""
    files: list[Path] = []
    seen: set[Path] = set()

    for path in paths:
        if not path.exists():
            raise FileNotFoundError(f"Path not found: {path}")
        if path.is_dir():
            if not recursive:
                raise IsADirectoryError(
                    f"'{path}' is a directory. Use --recursive to scan directories."
                )
            for child in sorted(path.rglob("*")):
                if child.is_file():
                    resolved = child.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        files.append(child)
        elif path.is_file():
            resolved = path.resolve()
            if resolved not in seen:
                seen.add(resolved)
                files.append(path)
        else:
            raise ValueError(f"Unsupported input path: {path}")

    return files


def extract_from_files(
    paths: Sequence[Path],
    *,
    recursive: bool = False,
    types: Iterable[str] | None = None,
    refang: bool = True,
    exclude_private: bool = False,
) -> IOCReport:
    """Read one or more files (or directories when recursive=True) and extract IOCs."""
    files = collect_input_files(paths, recursive=recursive)
    chunks: list[str] = []
    source_labels: list[str] = []

    for file_path in files:
        content = file_path.read_text(encoding="utf-8", errors="replace")
        chunks.append(content)
        source_labels.append(str(file_path))

    combined = "\n".join(chunks)
    return extract_iocs(
        combined,
        types=types,
        refang=refang,
        exclude_private=exclude_private,
        sources=source_labels,
    )
