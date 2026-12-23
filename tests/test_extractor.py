"""Unit tests for core IOC extraction, validation, refanging, and filtering."""

from __future__ import annotations

import hashlib
from pathlib import Path
import tempfile
import unittest

from ioc_extractor.extractor import (
    IOC_TYPES,
    extract_from_files,
    extract_iocs,
    normalize_selected_types,
    refang_text,
)


class TestIPv4Extraction(unittest.TestCase):
    def test_extracts_valid_ipv4_and_deduplicates(self) -> None:
        text = (
            "src=192.0.2.10 dst=198.51.100.25 repeat=192.0.2.10 "
            "sentence_end 203.0.113.7. cidr=192.0.2.11/24"
        )
        report = extract_iocs(text, types=["ipv4"])
        self.assertEqual(
            report.indicators["ipv4"],
            ["192.0.2.10", "192.0.2.11", "198.51.100.25", "203.0.113.7"],
        )

    def test_rejects_invalid_octets_leading_zeros_and_version_numbers(self) -> None:
        text = (
            "bad1=999.1.2.3 bad2=256.0.0.1 bad3=01.02.03.04 "
            "version=1.2.3.4.5 rel=v1.2.3.4 valid=198.51.100.9"
        )
        report = extract_iocs(text, types=["ipv4"])
        self.assertEqual(report.indicators["ipv4"], ["198.51.100.9"])

    def test_exclude_private_ipv4(self) -> None:
        text = (
            "rfc1918=10.0.0.1,172.16.4.5,192.168.1.100 "
            "loopback=127.0.0.1 linklocal=169.254.10.20 "
            "cgnat=100.64.0.1 reserved=240.0.0.1 unspec=0.0.0.0 "
            "multicast=224.0.0.1 "
            "doc1=192.0.2.10 doc2=198.51.100.20 doc3=203.0.113.55"
        )
        report = extract_iocs(text, types=["ipv4"], exclude_private=True)
        self.assertEqual(
            report.indicators["ipv4"],
            ["192.0.2.10", "198.51.100.20", "203.0.113.55"],
        )

    def test_rejects_windows_build_number_as_ipv4_and_domain(self) -> None:
        text = "os_build=10.0.19045.4529 valid_ip=198.51.100.77"
        report = extract_iocs(text, types=["ipv4", "domain"])
        self.assertEqual(report.indicators["ipv4"], ["198.51.100.77"])
        self.assertEqual(report.indicators["domain"], [])


class TestIPv6Extraction(unittest.TestCase):
    def test_extracts_bracketed_expanded_and_compressed_and_deduplicates(self) -> None:
        text = (
            "bracketed=[2001:db8::1]:443 "
            "expanded=2001:0db8:0000:0000:0000:0000:0000:0001 "
            "upper=2001:DB8::1 "
            "other=2001:db8:85a3::8a2e:370:7334 "
            "trailing_colon=2001:db8::2: connection closed"
        )
        report = extract_iocs(text, types=["ipv6"])
        self.assertEqual(
            report.indicators["ipv6"],
            ["2001:db8::1", "2001:db8::2", "2001:db8:85a3::8a2e:370:7334"],
        )

    def test_rejects_timestamps_macs_and_bare_double_colon(self) -> None:
        text = (
            "time=12:34:56 mac=00:1a:2b:3c:4d:5e sep=foo :: bar "
            "too_many=1:2:3:4:5:6:7:8:9 valid=2001:db8::99"
        )
        report = extract_iocs(text, types=["ipv6"])
        self.assertEqual(report.indicators["ipv6"], ["2001:db8::99"])

    def test_exclude_private_ipv6(self) -> None:
        text = (
            "unspec=:: loopback=::1 linklocal=fe80::1 ula=fc00::1 ula2=fd12:3456::1 "
            "mcast=ff02::1 mapped=::ffff:192.168.1.10 "
            "rfc3849_a=2001:db8::42 rfc3849_b=2001:db8:abcd::9"
        )
        report = extract_iocs(text, types=["ipv6"], exclude_private=True)
        self.assertEqual(
            report.indicators["ipv6"],
            ["2001:db8::42", "2001:db8:abcd::9"],
        )


class TestURLExtraction(unittest.TestCase):
    def test_extracts_http_https_ftp_and_trims_trailing_punctuation(self) -> None:
        text = (
            'Visit (https://C2.Example.COM/beacon?id=AbC123), '
            'download "http://drop.example.org/payload.bin"; '
            "archive at ftp://files.example.net/pub/data.zip. "
            "ipv6_url=https://[2001:0db8::1]:8443/api/v1! "
            "wiki=https://docs.example.org/wiki/Item_(test)."
        )
        report = extract_iocs(text, types=["url"])
        self.assertEqual(
            report.indicators["url"],
            [
                "ftp://files.example.net/pub/data.zip",
                "http://drop.example.org/payload.bin",
                "https://[2001:db8::1]:8443/api/v1",
                "https://c2.example.com/beacon?id=AbC123",
                "https://docs.example.org/wiki/Item_(test)",
            ],
        )

    def test_extracts_domains_embedded_in_urls(self) -> None:
        text = (
            "url1=https://sub.example.com/assets/app.min.js "
            "url2=http://192.0.2.50:8080/check "
            "url3=https://[2001:db8::1]/status"
        )
        report = extract_iocs(text, types=["url", "domain"])
        self.assertEqual(report.indicators["domain"], ["sub.example.com"])
        self.assertEqual(len(report.indicators["url"]), 3)


class TestDomainExtraction(unittest.TestCase):
    def test_normalizes_lowercase_and_deduplicates(self) -> None:
        text = "DNS query for C2.Example.COM and c2.example.com and mail.example.org."
        report = extract_iocs(text, types=["domain"])
        self.assertEqual(
            report.indicators["domain"],
            ["c2.example.com", "mail.example.org"],
        )

    def test_filters_common_file_extension_false_positives(self) -> None:
        false_positives = [
            "malware.exe",
            "kernel32.dll",
            "scanner.py",
            "settings.json",
            "auth.log",
            "notes.txt",
            "export.csv",
            "archive.zip",
            "report.pdf",
            "screenshot.png",
            "sysmon.evtx",
            "pipeline.yml",
            "config.yaml",
            "manifest.xml",
            "index.html",
            "bundle.js",
            "styles.css",
            "deploy.sh",
            "run.bat",
            "payload.ps1",
            "cache.tmp",
            "db.bak",
            "app.cfg",
            "desktop.ini",
            "nginx.conf",
            "backup.com.zip",
            "example.org.log",
        ]
        text = " ".join(false_positives) + " legitimate=beacon.example.net"
        report = extract_iocs(text, types=["domain"])
        self.assertEqual(report.indicators["domain"], ["beacon.example.net"])

    def test_rejects_config_namespaces_ambiguous_files_and_build_numbers(self) -> None:
        false_positives = [
            "app.config",
            "web.config",
            "java.lang.Object",
            "javax.crypto.Cipher",
            "os.path.join",
            "System.Text.Json",
            "System.Net.Http.HttpClient",
            "System.Net",
            "System.IO",
            "System.Data",
            "System.Security",
            "java.io",
            "java.net",
            "java.util.Map",
            "javax.net",
            "os.path.open",
            "com.sun.security",
            "org.apache.commons.io",
            "my_script.py",
            "archive.zip",
            "README.md",
            "10.0.19045.4529",
            "server.local",
            "service.internal",
            "Main.java",
            "Loader.class",
            "libcrypto.so",
            "helper.pl",
            "clip.mov",
            "main.rs",
            "model.ml",
            "com.example",
        ]
        text = " ".join(false_positives) + " valid=malicious.example.org"
        report = extract_iocs(text, types=["domain"])
        self.assertEqual(report.indicators["domain"], ["malicious.example.org"])

    def test_extracts_valid_domains_across_diverse_iana_tlds(self) -> None:
        valid_domains = [
            "alpha.example.com",
            "beta.example.org",
            "gamma.example.net",
            "api.example.io",
            "agent.example.ai",
            "portal.example.co.uk",
            "alerts.example.gov",
            "campus.example.edu",
            "beacon.example.xyz",
            "relay.example.top",
            "host.example.de",
            "kurum.example.tr",
            "soc.example.security",
            "edge.example.cloud",
            "intl.example.xn--p1ai",
            "java.com",
            "apache.org",
        ]
        text = " ".join(valid_domains)
        report = extract_iocs(text, types=["domain"])
        self.assertEqual(report.indicators["domain"], sorted(valid_domains))

    def test_allows_ambiguous_iana_tld_when_inside_explicit_url(self) -> None:
        text = (
            "bare_file=main.rs bare_doc=README.md "
            "explicit_url=https://portal.example.rs/login"
        )
        report = extract_iocs(text, types=["url", "domain"])
        self.assertEqual(report.indicators["url"], ["https://portal.example.rs/login"])
        self.assertEqual(report.indicators["domain"], ["portal.example.rs"])


class TestHashExtraction(unittest.TestCase):
    def test_hash_overlap_prevention_and_normalization(self) -> None:
        md5_val = hashlib.md5(b"alpha").hexdigest()
        sha1_val = hashlib.sha1(b"beta").hexdigest()
        sha256_val = hashlib.sha256(b"gamma").hexdigest()
        sha512_val = hashlib.sha512(b"delta").hexdigest()

        text = (
            f"md5={md5_val.upper()} dup_md5={md5_val} "
            f"sha1={sha1_val.upper()} "
            f"sha256={sha256_val.upper()} "
            f"sha512={sha512_val}"
        )
        report = extract_iocs(text, types=["md5", "sha1", "sha256"])

        # Each hash type must match ONLY its exact length; SHA-256 must never
        # leak into SHA-1 or MD5, and SHA-512 must never match any of them.
        self.assertEqual(report.indicators["md5"], [md5_val])
        self.assertEqual(report.indicators["sha1"], [sha1_val])
        self.assertEqual(report.indicators["sha256"], [sha256_val])

    def test_only_sha256_present_does_not_produce_md5_or_sha1(self) -> None:
        sha256_val = hashlib.sha256(b"only-sha256").hexdigest()
        report = extract_iocs(f"hash={sha256_val}", types=["md5", "sha1", "sha256"])
        self.assertEqual(report.indicators["md5"], [])
        self.assertEqual(report.indicators["sha1"], [])
        self.assertEqual(report.indicators["sha256"], [sha256_val])


class TestDefangAndRefang(unittest.TestCase):
    def test_refangs_defanged_indicators_by_default(self) -> None:
        text = (
            "url1=hxxps[:]//c2[.]example[.]com/stage "
            "url2=hxxp://drop(.)example(.)org/file "
            "ip=203[.]0[.]113[.]42 "
            "ip6=[2001[:]db8[:][:]1]"
        )
        self.assertIn("https://c2.example.com/stage", refang_text(text))
        report = extract_iocs(text)
        self.assertEqual(report.indicators["ipv4"], ["203.0.113.42"])
        self.assertEqual(report.indicators["ipv6"], ["2001:db8::1"])
        self.assertEqual(
            report.indicators["url"],
            ["http://drop.example.org/file", "https://c2.example.com/stage"],
        )
        self.assertEqual(
            report.indicators["domain"],
            ["c2.example.com", "drop.example.org"],
        )

    def test_no_refang_ignores_defanged_indicators(self) -> None:
        text = (
            "defanged_url=hxxps[:]//c2[.]example[.]com/stage "
            "defanged_ip=203[.]0[.]113[.]42 "
            "defanged_dom=evil(.)example(.)net "
            "normal_ip=192.0.2.5"
        )
        report = extract_iocs(text, refang=False)
        self.assertEqual(report.indicators["ipv4"], ["192.0.2.5"])
        self.assertEqual(report.indicators["url"], [])
        self.assertEqual(report.indicators["domain"], [])


class TestTypesAndFileCollection(unittest.TestCase):
    def test_normalize_selected_types(self) -> None:
        self.assertEqual(normalize_selected_types(None), IOC_TYPES)
        self.assertEqual(
            normalize_selected_types(["sha256,ipv4", "domain"]),
            ("ipv4", "domain", "sha256"),
        )
        with self.assertRaises(ValueError):
            normalize_selected_types(["unknown_type"])

    def test_recursive_directory_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            sub = root / "nested"
            sub.mkdir()
            (root / "a.log").write_text("hit 192.0.2.1 example.com\n", encoding="utf-8")
            (sub / "b.log").write_text("hit 198.51.100.2 example.org\n", encoding="utf-8")

            with self.assertRaises(IsADirectoryError):
                extract_from_files([root], recursive=False)

            report = extract_from_files([root], recursive=True, types=["ipv4", "domain"])
            self.assertEqual(report.indicators["ipv4"], ["192.0.2.1", "198.51.100.2"])
            self.assertEqual(report.indicators["domain"], ["example.com", "example.org"])
            self.assertEqual(len(report.sources), 2)


if __name__ == "__main__":
    unittest.main()
