"""Unit and integration tests for reporting formats and CLI behavior."""

from __future__ import annotations

import csv
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from ioc_extractor.cli import main
from ioc_extractor.extractor import extract_iocs
from ioc_extractor.reporter import format_report

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_LOG = REPO_ROOT / "examples" / "sample_security.log"


class TestReportingFormats(unittest.TestCase):
    def test_json_csv_and_text_outputs(self) -> None:
        text = "src=192.0.2.15 host=c2.example.com"
        report = extract_iocs(text, types=["ipv4", "domain"], sources=["unit.log"])

        text_out = format_report(report, "text")
        self.assertIn("IOC Extraction Report", text_out)
        self.assertIn("[IPV4] (1)", text_out)
        self.assertIn("192.0.2.15", text_out)
        self.assertIn("[DOMAIN] (1)", text_out)
        self.assertIn("c2.example.com", text_out)

        json_out = format_report(report, "json")
        parsed = json.loads(json_out)
        self.assertEqual(parsed["summary"]["total"], 2)
        self.assertEqual(parsed["indicators"]["ipv4"], ["192.0.2.15"])
        self.assertEqual(parsed["indicators"]["domain"], ["c2.example.com"])

        csv_out = format_report(report, "csv")
        rows = list(csv.reader(io.StringIO(csv_out)))
        self.assertEqual(
            rows,
            [
                ["type", "indicator"],
                ["ipv4", "192.0.2.15"],
                ["domain", "c2.example.com"],
            ],
        )

    def test_unsupported_format_raises(self) -> None:
        report = extract_iocs("192.0.2.1", types=["ipv4"])
        with self.assertRaises(ValueError):
            format_report(report, "xml")


class TestCLI(unittest.TestCase):
    def test_cli_stdin_reading_with_dash(self) -> None:
        stdin = io.StringIO("alert from 203[.]0[.]113[.]9 connecting to hxxps://c2[.]example[.]com/in\n")
        stdout = io.StringIO()
        stderr = io.StringIO()

        exit_code = main(["-", "--format", "json"], stdin=stdin, stdout=stdout, stderr=stderr)
        self.assertEqual(exit_code, 0)
        self.assertEqual(stderr.getvalue(), "")

        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["sources"], ["<stdin>"])
        self.assertEqual(payload["indicators"]["ipv4"], ["203.0.113.9"])
        self.assertEqual(payload["indicators"]["url"], ["https://c2.example.com/in"])
        self.assertEqual(payload["indicators"]["domain"], ["c2.example.com"])

    def test_cli_types_filter_and_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "report.csv"
            stdout = io.StringIO()
            stderr = io.StringIO()

            exit_code = main(
                [
                    str(SAMPLE_LOG),
                    "--types",
                    "ipv4,sha256",
                    "--exclude-private",
                    "--format",
                    "csv",
                    "--output",
                    str(out_file),
                ],
                stdout=stdout,
                stderr=stderr,
            )
            self.assertEqual(exit_code, 0)
            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(stderr.getvalue(), "")

            rows = list(csv.reader(io.StringIO(out_file.read_text(encoding="utf-8"))))
            self.assertEqual(rows[0], ["type", "indicator"])
            extracted = {(row[0], row[1]) for row in rows[1:]}
            self.assertIn(("ipv4", "192.0.2.15"), extracted)
            self.assertIn(("ipv4", "198.51.100.42"), extracted)
            self.assertIn(("ipv4", "203.0.113.42"), extracted)
            self.assertNotIn(("ipv4", "10.0.0.25"), extracted)
            self.assertNotIn(("ipv4", "192.168.1.40"), extracted)
            self.assertNotIn(("ipv4", "127.0.0.1"), extracted)
            self.assertIn(
                (
                    "sha256",
                    "74bb7db23deb06c35c5cc4433dba32cd95a7f08d2dbc0efd243e86870f75db34",
                ),
                extracted,
            )

    def test_cli_no_refang_on_sample_log(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        exit_code = main(
            [str(SAMPLE_LOG), "--no-refang", "--format", "json"],
            stdout=stdout,
            stderr=stderr,
        )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())

        # Defanged IP and URLs must not appear when --no-refang is enabled.
        self.assertNotIn("203.0.113.42", payload["indicators"]["ipv4"])
        self.assertNotIn("https://c2.example.com/stage1/check", payload["indicators"]["url"])
        self.assertNotIn("http://updates.example.net/pkg/agent.zip", payload["indicators"]["url"])
        # Normal indicators must still be extracted.
        self.assertIn("192.0.2.15", payload["indicators"]["ipv4"])
        self.assertIn("https://c2.example.com/beacon?id=alpha01", payload["indicators"]["url"])

    def test_cli_error_exit_codes(self) -> None:
        stderr = io.StringIO()
        code = main(["--types", "not_a_type", str(SAMPLE_LOG)], stderr=stderr)
        self.assertEqual(code, 2)
        self.assertIn("Unsupported IOC type", stderr.getvalue())

        stderr = io.StringIO()
        code = main(["nonexistent_file_12345.log"], stderr=stderr)
        self.assertEqual(code, 1)
        self.assertIn("Path not found", stderr.getvalue())

    def test_subprocess_cli_on_sample_security_log(self) -> None:
        env = os.environ.copy()
        src_path = str(REPO_ROOT / "src")
        existing_pythonpath = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            f"{src_path}{os.pathsep}{existing_pythonpath}"
            if existing_pythonpath
            else src_path
        )

        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "ioc_extractor",
                str(SAMPLE_LOG),
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            check=False,
            cwd=str(REPO_ROOT),
            env=env,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)

        # Verify all expected IOC categories from examples/sample_security.log.
        self.assertEqual(
            payload["indicators"]["ipv4"],
            [
                "10.0.0.25",
                "127.0.0.1",
                "192.0.2.15",
                "192.168.1.40",
                "198.51.100.42",
                "203.0.113.42",
            ],
        )
        self.assertEqual(
            payload["indicators"]["ipv6"],
            [
                "::1",
                "2001:db8::1",
                "2001:db8:85a3::8a2e:370:7334",
                "fe80::1",
            ],
        )
        self.assertEqual(
            payload["indicators"]["domain"],
            [
                "c2.example.com",
                "drop.example.org",
                "files.example.org",
                "updates.example.net",
            ],
        )
        self.assertEqual(
            payload["indicators"]["url"],
            [
                "ftp://files.example.org/pub/drop.tar.gz",
                "http://drop.example.org/payload.bin",
                "http://updates.example.net/pkg/agent.zip",
                "https://c2.example.com/beacon?id=alpha01",
                "https://c2.example.com/stage1/check",
            ],
        )
        self.assertEqual(
            payload["indicators"]["md5"],
            ["6b7053944681f9b77697ae85dec5b484"],
        )
        self.assertEqual(
            payload["indicators"]["sha1"],
            ["670e4b9614b3ecf73a96672aa61fa6c5c4312c50"],
        )
        self.assertEqual(
            payload["indicators"]["sha256"],
            ["74bb7db23deb06c35c5cc4433dba32cd95a7f08d2dbc0efd243e86870f75db34"],
        )


if __name__ == "__main__":
    unittest.main()
