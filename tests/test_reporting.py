import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from unittest import mock

import incident_pack
from incidentpack.reporting import (
    ReportValidationError,
    build_collection_summary,
    redact_secret_text,
    sanitize_report,
    validate_report,
    write_outputs,
)


class ReportingTests(unittest.TestCase):
    def test_concurrent_writers_keep_dotted_host_report_pairs_distinct(self):
        count = 8
        ready = Barrier(count, timeout=10)
        with tempfile.TemporaryDirectory() as tmpdir, mock.patch(
            "incidentpack.reporting.writer.dt"
        ) as clock:
            clock.datetime.now.return_value.strftime.return_value = "20261220_120000"
            base = Path(tmpdir) / "incident_pack_host.lan_20261220_120000"
            previous = [Path(f"{base}.md"), Path(f"{base}_01.json")]
            for path in previous:
                path.write_text("prior report")

            def publish(index):
                target = f"host-{index}.example.test"
                evidence = incident_pack.mock_evidence(target, None, [443])
                evidence["meta"]["host"] = "host.lan"
                ready.wait()
                return target, write_outputs(evidence, tmpdir, md_max_lines=10)

            with ThreadPoolExecutor(max_workers=count) as pool:
                reports = list(pool.map(publish, range(count)))
            self.assertEqual(len({paths["json"] for _, paths in reports}), count)
            for target, paths in reports:
                json_path, md_path = Path(paths["json"]), Path(paths["md"])
                self.assertEqual(json_path.stem, md_path.stem)
                self.assertEqual(json.loads(json_path.read_text())["meta"]["target"], target)
                self.assertIn(target, md_path.read_text())
            for path in previous:
                self.assertEqual(path.read_text(), "prior report")
            self.assertEqual(len(list(Path(tmpdir).iterdir())), count * 2 + len(previous))

    def test_failed_write_releases_reservation_and_temporary_file(self):
        evidence = incident_pack.mock_evidence("localhost", None, [])
        with tempfile.TemporaryDirectory() as tmpdir:
            with mock.patch("incidentpack.reporting.writer.os.fsync", side_effect=OSError("full")):
                with self.assertRaisesRegex(OSError, "full"):
                    write_outputs(evidence, tmpdir, md_max_lines=10)
            self.assertEqual(list(Path(tmpdir).iterdir()), [])

    def test_completed_report_between_selection_and_reservation_is_preserved(self):
        evidence = incident_pack.mock_evidence("localhost", None, [])
        with tempfile.TemporaryDirectory() as tmpdir:
            base = str(Path(tmpdir) / "incident_pack_host.lan_20261220_120000")
            prior = Path(f"{base}.json")
            prior.write_text("previous")
            with mock.patch(
                "incidentpack.reporting.writer.choose_output_base",
                side_effect=[base, f"{base}_01"],
            ):
                paths = write_outputs(evidence, tmpdir, md_max_lines=10)
            self.assertEqual(prior.read_text(), "previous")
            self.assertEqual(paths["json"], f"{base}_01.json")
            self.assertEqual(list(Path(tmpdir).glob("*.lock")), [])

    def test_collection_summary_counts_collection_quality_not_health(self):
        evidence = incident_pack.mock_evidence("10.20.30.40", None, [443, 22])
        evidence["commands"][0]["ok"] = False
        evidence["commands"][0]["timed_out"] = True
        evidence["ping"]["parse_error"] = "unrecognized output"

        summary = build_collection_summary(evidence)

        self.assertEqual(summary["commands_total"], 6)
        self.assertEqual(summary["commands_succeeded"], 5)
        self.assertEqual(summary["commands_failed"], 1)
        self.assertEqual(summary["commands_timed_out"], 1)
        self.assertEqual(summary["tcp_total"], 2)
        self.assertEqual(summary["tcp_succeeded"], 1)
        self.assertEqual(summary["tcp_failed"], 1)
        self.assertEqual(summary["parser_errors"], 1)

    def test_mock_report_satisfies_schema_contract(self):
        evidence = incident_pack.mock_evidence("10.20.30.40", "app.example.com", [443])
        validate_report(evidence)

    def test_wrong_schema_version_is_rejected(self):
        evidence = incident_pack.mock_evidence("10.20.30.40", None, [443])
        evidence["schema_version"] = 1
        with self.assertRaisesRegex(ReportValidationError, "schema_version"):
            validate_report(evidence)

    def test_inconsistent_collection_summary_is_rejected(self):
        evidence = incident_pack.mock_evidence("10.20.30.40", None, [443])
        evidence["collection_summary"]["commands_succeeded"] = 999
        with self.assertRaisesRegex(ReportValidationError, "inconsistent"):
            validate_report(evidence)

    def test_missing_command_contract_field_is_rejected(self):
        evidence = incident_pack.mock_evidence("10.20.30.40", None, [443])
        del evidence["commands"][0]["duration_ms"]
        evidence["collection_summary"] = build_collection_summary(evidence)
        with self.assertRaisesRegex(ReportValidationError, "duration_ms"):
            validate_report(evidence)

    def test_secret_bearing_keys_are_rejected(self):
        evidence = incident_pack.mock_evidence("10.20.30.40", None, [443])
        evidence["integrations"] = {"netbox": {"token": "do-not-write-me"}}
        with self.assertRaisesRegex(ReportValidationError, "forbidden secret-bearing"):
            validate_report(evidence)

    def test_secret_values_are_redacted_inside_raw_text(self):
        evidence = incident_pack.mock_evidence("10.20.30.40", None, [443])
        evidence["commands"][0]["stdout"] = (
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz\n"
            "password=hunter2\n"
            "normal evidence remains"
        )
        safe = sanitize_report(evidence)
        output = safe["commands"][0]["stdout"]
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz", output)
        self.assertNotIn("hunter2", output)
        self.assertIn("[REDACTED]", output)
        self.assertIn("normal evidence remains", output)

    def test_writer_redacts_secret_values_before_disk(self):
        evidence = incident_pack.mock_evidence("10.20.30.40", None, [443])
        evidence["commands"][0]["stderr"] = "Authorization: Basic dXNlcjpwYXNz"
        with tempfile.TemporaryDirectory() as tmpdir:
            paths = write_outputs(evidence, tmpdir, md_max_lines=10)
            raw_json = Path(paths["json"]).read_text(encoding="utf-8")
            raw_md = Path(paths["md"]).read_text(encoding="utf-8")
        self.assertNotIn("dXNlcjpwYXNz", raw_json)
        self.assertNotIn("dXNlcjpwYXNz", raw_md)
        self.assertIn("[REDACTED]", raw_json)

    def test_quoted_credentials_and_token_auth_are_redacted(self):
        for text in (
            "Authorization: Token PRIVATE",
            '{"Authorization": "Token PRIVATE"}',
            '{"access_token": "prefix PRIVATE, tail"}',
            json.dumps({"password": 'prefix "PRIVATE"'}),
            "api-key='prefix PRIVATE'",
        ):
            with self.subTest(text=text):
                self.assertNotIn("PRIVATE", redact_secret_text(text))
        evidence = incident_pack.mock_evidence("localhost", None, [443])
        evidence["extra"] = {"access_token": "PRIVATE"}
        with self.assertRaises(ReportValidationError):
            validate_report(evidence)

    def test_oauth_and_authorization_variants_in_text_and_nested_fields(self):
        evidence = incident_pack.mock_evidence("localhost", None, [443])
        for key in (
            "client_secret",
            "Client-Secret",
            "clientSecret",
            "refresh_token",
            "Refresh-Token",
            "refreshToken",
            "Proxy-Authorization",
            "HTTP_AUTHORIZATION",
            "X-API-Key",
        ):
            with self.subTest(key=key):
                for text in (f"{key}=PRIVATE", json.dumps({key: 'a "PRIVATE" value'})):
                    self.assertNotIn("PRIVATE", redact_secret_text(text))
                evidence["extra"] = [{"nested": {key: "PRIVATE"}}]
                with self.assertRaises(ReportValidationError):
                    validate_report(evidence)

        for header in (
            "Authorization=Bearer PRIVATE",
            "authorization: ApiKey PRIVATE",
            'Proxy-Authorization: Digest username="demo", response="PRIVATE"',
            "AUTHORIZATION: PRIVATE",
            "Authorization: Custom prefix PRIVATE",
        ):
            with self.subTest(header=header):
                safe = redact_secret_text(header + "\nnormal diagnostics")
                self.assertNotIn("PRIVATE", safe)
                self.assertIn("normal diagnostics", safe)

    def test_multiline_authorization_keeps_the_next_diagnostic(self):
        for header in (
            "Authorization:\nBearer PRIVATE",
            "Proxy-Authorization: Basic\r\nPRIVATE",
            "HTTP_AUTHORIZATION = \r\n\tToken PRIVATE",
            "Authorization: Api-Key\nPRIVATE",
            'Authorization: Digest username="demo",\r\n\tresponse="PRIVATE",\r\n nonce="PRIVATE"',
            'Authorization: Digest username="demo",\nresponse="PRIVATE"',
            "Authorization: Bearer \\\nPRIVATE",
            '"Authorization":\n  "Custom PRIVATE"',
            'Authorization: "Custom first\nPRIVATE"',
        ):
            with self.subTest(header=header):
                safe = redact_secret_text(header + "\nnormal diagnostics")
                self.assertNotIn("PRIVATE", safe)
                self.assertIn("[REDACTED]", safe)
                self.assertTrue(safe.endswith("\nnormal diagnostics"))
                self.assertEqual(redact_secret_text(safe), safe)

    def test_redact_secret_text_preserves_normal_network_output(self):
        raw = "tcp 10.0.0.1:443 connected; token bucket rate=100"
        self.assertEqual(redact_secret_text(raw), raw)

    def test_nonfinite_numbers_rejected_before_publication(self):
        evidence = incident_pack.mock_evidence("localhost", None, [443])
        evidence["collection"]["tcp_timeout_seconds"] = float("nan")
        with tempfile.TemporaryDirectory() as out:
            with self.assertRaises(ReportValidationError):
                write_outputs(evidence, out, 10)
            self.assertFalse(list(Path(out).iterdir()))

    def test_non_json_serializable_value_is_rejected(self):
        evidence = incident_pack.mock_evidence("10.20.30.40", None, [443])
        evidence["context"]["impact"] = {1, 2, 3}
        with self.assertRaisesRegex(ReportValidationError, "not JSON serializable"):
            validate_report(evidence)

    def test_markdown_surfaces_collection_summary(self):
        evidence = incident_pack.mock_evidence("10.20.30.40", None, [443, 22])
        markdown = incident_pack.build_markdown(evidence)
        self.assertIn("## Collection Summary", markdown)
        self.assertIn("Host commands: **6/6 succeeded**", markdown)
        self.assertIn("TCP checks: **1/2 connected**", markdown)
        self.assertIn("Parser errors: **0**", markdown)

    def test_markdown_preserves_cloud_probe_and_command_format(self):
        evidence = {
            "meta": {"timestamp_utc": "2026-12-22T12:00:00Z", "host": "host", "os": "Linux",
                     "target": "192.0.2.1", "dns_name": "app.example.test", "ports": [443, 22],
                     "mode": "mock", "scenario": "test"},
            "context": {},
            "schema_version": 2,
            "cloud": {"provider": "azure", "name": "vm", "location": "eastus",
                      "network": {"nics": [None, {"name": "empty"}, {
                          "name": "eth0", "private_ips": ["10.0.0.1", "10.0.0.2"],
                          "public_ips": ["192.0.2.2"], "virtual_networks": ["net"],
                          "subnets": ["sub"], "network_security_group": "nsg",
                      }]}},
            "ping": {"status": "partial", "packets_sent": 2, "packets_received": 1,
                     "packet_loss_percent": 50, "avg_latency_ms": 2.5, "parse_error": "ping note"},
            "traceroute": {"status": "partial", "hop_count": 3, "timeout_hops": 1,
                           "target_reached": False, "parse_error": "trace note"},
            "commands": [{"cmd": "probe", "stdout": " a\nb ", "stderr": " error "},
                         {"cmd": "empty", "stdout": "", "stderr": ""}],
        }
        markdown = incident_pack.build_markdown(evidence, md_max_lines=3)
        self.assertEqual(markdown, "\n".join([
            "# Incident Evidence Pack", "", "## Metadata",
            "- Report Schema: `2`", "- Timestamp (UTC): `2026-12-22T12:00:00Z`",
            "- Host: `host`", "- OS: `Linux`", "- Target: `192.0.2.1`",
            "- DNS Name: `app.example.test`", "- Ports: `443, 22`", "- Mode: `mock`",
            "- Mock Scenario: `test`", "", "## Cloud Context", "- Provider: `azure`",
            "- Resource: `vm`", "- Region: `eastus`", "- NIC `empty`",
            "- NIC `eth0`: private=10.0.0.1,10.0.0.2, public=192.0.2.2, vnet=net, subnet=sub, nsg=nsg",
            "", "## Context", "- **Impact**: ", "- **Symptoms**: ", "- **Scope**: ",
            "- **Recent Changes**: ", "- **Actions Taken**: ", "", "## Key Results",
            "- Ping: **PARTIAL** (received 1/2, loss 50%, avg 2.5 ms)", "  - Parse note: `ping note`",
            "- Traceroute: **PARTIAL** (3 hops observed, 1 timeout hop, target not reached)",
            "  - Parse note: `trace note`", "", "## Raw Command Outputs", "### `probe`",
            "", "```text", "a", "b", "",
            "... (truncated; full output preserved in JSON) [5 lines total]", "```", "",
            "### `empty`", "", "```text", "(no output)", "```", "",
        ]))
        self.assertIn("a\nb\n\n[stderr]\nerror", incident_pack.build_markdown(evidence))

    def test_writer_validates_before_creating_outputs(self):
        evidence = incident_pack.mock_evidence("10.20.30.40", None, [443])
        evidence["schema_version"] = 999
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(ReportValidationError):
                write_outputs(evidence, tmpdir, md_max_lines=10)
            self.assertEqual(list(Path(tmpdir).iterdir()), [])

    def test_writer_outputs_parseable_json_with_trailing_newline(self):
        evidence = incident_pack.mock_evidence("10.20.30.40", None, [443])
        with tempfile.TemporaryDirectory() as tmpdir:
            paths = write_outputs(evidence, tmpdir, md_max_lines=10)
            raw = Path(paths["json"]).read_text(encoding="utf-8")
            parsed = json.loads(raw)
            self.assertTrue(raw.endswith("\n"))
            self.assertEqual(parsed["schema_version"], 2)
            self.assertEqual(parsed["collection_summary"]["commands_total"], 6)


if __name__ == "__main__":
    unittest.main()
