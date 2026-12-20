"""Exercise the public CLI and real report writers using only offline evidence."""

import io
import json
import os
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from importlib.util import find_spec
from pathlib import Path
from unittest import mock

from incidentpack.application import IncidentPackRequest, run_incident_pack
from incidentpack.cli import main
from incidentpack.collectors import iosxe
from incidentpack.evidence import mock_evidence
from incidentpack.integrations.netbox import NetBoxDevice
from incidentpack.reporting import ReportValidationError, validate_report

HOST = "192.0.2.10"
FIXTURES = Path(__file__).parent / "fixtures" / "iosxe"


def fixture(name):
    return (FIXTURES / (name + ".txt")).read_text(encoding="utf-8")


class IOSXEIntegrationTests(unittest.TestCase):
    def patch(self, name, **kwargs):
        patcher = mock.patch(name, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def setUp(self):
        self.connect = self.patch("socket.socket.connect", side_effect=AssertionError("network"))
        self.patch("incidentpack.evidence.detect_os", return_value="linux")
        self.patch("incidentpack.evidence.os_commands", return_value=[["ip", "route"]])
        host = mock_evidence(HOST, None, [443])
        self.host = self.patch(
            "incidentpack.collectors.host.run_command", return_value=host["commands"][1]
        )
        self.patch("incidentpack.collectors.tcp.tcp_check", return_value=host["tcp"][0])
        self.real_session = iosxe._session
        self.session = self.patch("incidentpack.collectors.iosxe._session")
        self.send = self.session.return_value.__enter__.return_value.send_command
        self.outputs = [
            fixture("interfaces/crc_errors"),
            fixture("routes/multiple_next_hops"),
            fixture("bgp/zero_prefixes"),
        ]
        self.send.side_effect = self.outputs

    def tearDown(self):
        self.connect.assert_not_called()

    def cli(self, *args, target=("--target", HOST), expected=0):
        stdout = io.StringIO()
        with tempfile.TemporaryDirectory() as directory, redirect_stdout(stdout):
            code = main(
                [*target, "--ports", "443", "--non-interactive", "--out-dir", directory, *args]
            )
            self.assertEqual(code, expected, stdout.getvalue())
            (report,) = Path(directory).glob("*.json")
            data = json.loads(report.read_text(encoding="utf-8"))
            markdown = report.with_suffix(".md").read_text(encoding="utf-8")
        validate_report(data)
        self.assertEqual(data["schema_version"], 2)
        return data, markdown, stdout.getvalue()

    def test_host_only_and_opt_in_share_identical_health_and_host_counts(self):
        host, markdown, stdout = self.cli()
        self.session.assert_not_called()
        self.assertNotIn("device_evidence", host)
        self.assertNotIn("IOS-XE", markdown + stdout)
        data, markdown, stdout = self.cli("--iosxe", "--iosxe-timeout", "7", "--workers", "2")
        for key in ("health", "collection_summary", "commands", "tcp", "routes"):
            self.assertEqual(data[key], host[key])
        self.assertEqual(data["device_evidence"]["interfaces"]["items"][0]["crc_errors"], 4)
        self.assertIn("IOS-XE collection: SUCCESS", stdout)
        self.assertIn("1 with nonzero cumulative errors or drops", markdown)
        self.assertIn("2 prefixes, 3 paths, default route absent", markdown)
        self.assertIn("1/1 established, 1 with zero prefixes", markdown)
        self.assertEqual(self.send.call_count, 3)
        self.assertTrue(all(c.kwargs["read_timeout"] == 7 for c in self.send.call_args_list))

    def test_mock_skips_even_injected_live_device_collector(self):
        with (
            mock.patch.object(iosxe, "collect_iosxe") as collector,
            mock.patch.object(iosxe, "_credentials") as credentials,
        ):
            data, markdown, stdout = self.cli("--mock", "--iosxe")
            self.assertEqual(data["device_evidence"]["status"], "skipped")
            self.assertIn("mock_mode", markdown)
            self.assertIn("SKIPPED", stdout)
            self.host.assert_not_called()
            self.session.assert_not_called()
            collector.assert_not_called()
            credentials.assert_not_called()

    def test_invalid_policy_fails_before_host_or_device_io(self):
        for flags in (
            ["--iosxe-budget", "5"],
            ["--iosxe", "--iosxe-budget", "181"],
            ["--iosxe", "--iosxe-timeout", "0"],
        ):
            with (
                self.subTest(flags=flags),
                redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as exc,
            ):
                main(["--target", HOST, *flags])
            self.assertEqual(exc.exception.code, 2)
        self.session.assert_not_called()
        self.host.assert_not_called()

    def test_partial_routes_keep_host_and_bgp(self):
        self.outputs[1] = fixture("routes/default_route").rsplit("\n", 2)[0]
        data, markdown, stdout = self.cli("--iosxe", "--workers", "1", expected=1)
        device = data["device_evidence"]
        self.assertEqual(device["status"], "partial")
        self.assertEqual(device["routes"]["error_type"], "parse_error")
        self.assertEqual(device["bgp"]["status"], "success")
        self.assertIn("IPv4 routes: parse_error", markdown)
        self.assertIn("PARTIAL", stdout)
        self.assertEqual(data["health"]["status"], "healthy")

    def test_incomplete_route_group_is_partial_in_ticket_and_cli(self):
        ticket = self.patch("incidentpack.application.ServiceNowClient").return_value
        ticket.add_work_notes.return_value.number = "INC123"
        header, group, first, _ = fixture("routes/no_default_route").splitlines()
        self.outputs[1] = "\n".join([header, group, first, "S 203.0.113.0/24 [1/0] via 192.0.2.1"])
        env = {
            "SERVICENOW_URL": "https://example.test",
            "SERVICENOW_USER": "user",
            "SERVICENOW_PASSWORD": "test",
        }
        with mock.patch.dict(os.environ, env):
            data, markdown, stdout = self.cli("--iosxe", "--servicenow-update", "INC123", expected=1)
        self.assertIn("IOS-XE collection: PARTIAL", stdout)
        self.assertEqual(data["device_evidence"]["routes"]["items"], [])
        self.assertEqual(data["device_evidence"]["bgp"]["status"], "success")
        self.assertEqual(data["health"]["status"], "healthy")
        ticket.add_work_notes.assert_called_once()
        for summary in (markdown, ticket.add_work_notes.call_args.args[1]):
            self.assertIn("IPv4 routes: parse_error", summary)
            self.assertNotIn("203.0.113.0/24", summary)

    def test_transport_failure_stops_device_only(self):
        self.outputs[1] = TimeoutError("PRIVATE-TRANSCRIPT")
        data, markdown, stdout = self.cli("--iosxe", expected=1)
        device = data["device_evidence"]
        self.assertEqual(device["status"], "partial")
        self.assertEqual(device["bgp"]["status"], "skipped")
        self.assertIn("command_timeout", stdout)
        self.assertNotIn("PRIVATE", json.dumps(data) + markdown + stdout)
        self.session.return_value.__exit__.assert_called_once()

    @unittest.skipUnless(find_spec("netmiko"), "requires the optional cisco extra")
    def test_driver_read_timeout_preserves_host_and_limits_ticket_details(self):
        from netmiko.cisco.cisco_ios import CiscoIosSSH
        from netmiko.exceptions import ReadTimeout

        ticket = self.patch("incidentpack.application.ServiceNowClient").return_value
        ticket.add_work_notes.return_value.number = "INC123"
        env = {
            "IOSXE_USERNAME": "test",
            "IOSXE_PASSWORD": "PRIVATE-PASSWORD",
            "SERVICENOW_URL": "https://example.test",
            "SERVICENOW_USER": "user",
            "SERVICENOW_PASSWORD": "test",
        }
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(iosxe, "_session", self.real_session),
            mock.patch.object(CiscoIosSSH, "establish_connection"),
            mock.patch.object(CiscoIosSSH, "find_prompt", return_value="lab-router#"),
            mock.patch.object(CiscoIosSSH, "session_preparation", CiscoIosSSH.set_base_prompt),
            mock.patch.object(
                CiscoIosSSH,
                "send_command",
                side_effect=[self.outputs[0], ReadTimeout("PRIVATE-PROMPT")],
            ) as send,
        ):
            data, markdown, stdout = self.cli(
                "--iosxe", "--servicenow-update", "INC123", expected=1
            )
        self.assertEqual(
            [call.args[0] for call in send.call_args_list], ["show interfaces", "show ip route"]
        )
        device = data["device_evidence"]
        self.assertEqual(device["status"], "partial")
        self.assertEqual(device["routes"]["error_type"], "command_timeout")
        self.assertEqual(device["bgp"]["status"], "skipped")
        self.assertEqual(data["health"]["status"], "healthy")
        ticket.add_work_notes.assert_called_once()
        notes = ticket.add_work_notes.call_args.args[1]
        self.assertIn("IPv4 routes: command_timeout", notes)
        self.assertNotIn("TenGigabitEthernet1", notes)
        self.assertNotIn("PRIVATE", notes + markdown + stdout + json.dumps(data))

    def test_missing_extra_preserves_live_host_report(self):
        with (
            mock.patch.dict(sys.modules, {"netmiko.channel": None}),
            mock.patch.object(iosxe, "_session", self.real_session),
        ):
            data, markdown, stdout = self.cli("--iosxe", expected=1)
        self.assertEqual(data["device_evidence"]["status"], "failed")
        self.assertIn("dependency_missing", markdown)
        self.assertIn(".[cisco]", stdout)
        self.assertEqual(data["collection_summary"]["commands_succeeded"], 1)

    def test_inventory_and_netbox_resolve_the_authorized_host(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "inventory.json"
            config.write_text(json.dumps({"devices": {"edge": {"address": HOST}}}))
            self.cli("--config", str(config), "--iosxe", target=("--device", "edge"))
        self.assertEqual(self.session.call_args.args[0], HOST)
        netbox = self.patch("incidentpack.application.NetBoxClient")
        netbox.return_value.get_device.return_value = NetBoxDevice(name="edge", address=HOST)
        self.send.side_effect = self.outputs
        with mock.patch.dict(
            os.environ, {"NETBOX_URL": "https://example.test", "NETBOX_TOKEN": "test"}
        ):
            data, _, _ = self.cli("--iosxe", target=("--netbox-device", "edge"))
        self.assertEqual(data["inventory"]["source"], "netbox")
        self.assertEqual(self.session.call_args.args[0], HOST)
        self.assertEqual(self.session.call_count, 2)

    def test_ticket_includes_only_device_summary_even_with_local_extensions(self):
        ticket = self.patch("incidentpack.application.ServiceNowClient").return_value
        ticket.add_work_notes.return_value.number = "INC123"
        collect = iosxe.collect_iosxe

        def extended(*args, **kwargs):
            result = collect(*args, **kwargs)
            result["raw"] = "PRIVATE-DEVICE-TRANSCRIPT"
            result["bgp"]["items"][0]["diagnostic"] = "PRIVATE-NEIGHBOR"
            return result

        self.patch("incidentpack.collectors.iosxe.collect_iosxe", side_effect=extended)
        env = {
            "SERVICENOW_URL": "https://example.test",
            "SERVICENOW_USER": "user",
            "SERVICENOW_PASSWORD": "test",
        }
        with mock.patch.dict(os.environ, env):
            data, markdown, stdout = self.cli("--iosxe", "--servicenow-update", "INC123")
        self.assertEqual(data["integrations"]["servicenow"]["status"], "updated")
        ticket.add_work_notes.assert_called_once()
        notes = ticket.add_work_notes.call_args.args[1]
        self.assertIn("1/1 established", notes)
        for private in ("PRIVATE-DEVICE", "PRIVATE-NEIGHBOR", "TenGigabitEthernet1", "203.0.113.4"):
            self.assertIn(private, json.dumps(data))
            self.assertNotIn(private, notes + markdown + stdout)

    def test_empty_routes_and_unconfigured_bgp_are_successful_observations(self):
        self.outputs[1:] = ["Gateway of last resort is not set", fixture("bgp/not_configured")]
        data, markdown, _ = self.cli("--iosxe")
        self.assertEqual(data["device_evidence"]["status"], "success")
        self.assertIn("0 prefixes, 0 paths, default route absent", markdown)
        self.assertIn("BGP: not_configured", markdown)

    def test_invalid_device_output_cannot_reach_service_now(self):
        ticket = self.patch("incidentpack.application.ServiceNowClient")
        self.patch(
            "incidentpack.collectors.iosxe.collect_iosxe",
            return_value={
                "platform": "cisco_iosxe",
                "status": "success",
                "raw": "PRIVATE",
            },
        )
        with redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit) as error:
            self.cli("--iosxe", "--servicenow-update", "INC123")
        self.assertEqual(error.exception.code, 2)
        self.assertNotIn("PRIVATE", stderr.getvalue())
        ticket.assert_not_called()

    def test_device_exception_preserves_local_reports_and_legacy_host_injection(self):
        device = mock.Mock(side_effect=RuntimeError("PRIVATE-DEVICE-ERROR"))

        def legacy(
            target,
            dns_name,
            ports,
            timeout,
            non_interactive,
            inventory,
            tcp_timeout,
            tcp_attempts,
            max_workers,
        ):
            report = mock_evidence(target, dns_name, ports)
            report["meta"]["mode"] = "live"
            return report

        with tempfile.TemporaryDirectory() as folder:
            result = run_incident_pack(
                IncidentPackRequest(
                    target=HOST,
                    ports=[443],
                    iosxe=True,
                    iosxe_timeout=6,
                    iosxe_budget=25,
                    out_dir=folder,
                ),
                live_collector=legacy,
                iosxe_collector=device,
            )
            for path in result.output_paths.values():
                output = Path(path).read_text(encoding="utf-8")
                self.assertNotIn("PRIVATE", output)
                self.assertIn("collector_error", output)
        self.assertEqual(result.exit_code, 1)
        device.assert_called_once_with(HOST, mock=False, command_timeout=6, budget=25)

    def test_schema_rejects_invalid_device_records_and_inconsistent_outcomes(self):
        data, _, _ = self.cli("--iosxe")
        for key in data["device_evidence"]:
            with self.subTest(missing=key), self.assertRaises(ReportValidationError):
                changed = deepcopy(data)
                del changed["device_evidence"][key]
                validate_report(changed)
        for path, bad in (
            (["status"], "failed"),
            (["duration_ms"], True),
            (["platform"], "other"),
            (["interfaces", "items", 0, "crc_errors"], -1),
            (["routes", "items", 0, "prefix"], "invalid"),
            (["routes", "items"], {}),
            (["routes", "command"], "arbitrary"),
            (["bgp", "items", 0, "state"], "idle"),
            (["bgp", "error_type"], "PRIVATE-TRANSCRIPT"),
            (["bgp"], None),
        ):
            with self.subTest(path=path), self.assertRaises(ReportValidationError):
                changed = deepcopy(data)
                part = changed["device_evidence"]
                for key in path[:-1]:
                    part = part[key]
                part[path[-1]] = bad
                validate_report(changed)

    def test_host_and_device_share_pool_and_emit_safe_progress(self):
        rendezvous = threading.Barrier(2, timeout=5)
        host_result = self.host.return_value
        events = []

        def host_command(*args, **kwargs):
            rendezvous.wait()
            return host_result

        def collect(host, **kwargs):
            rendezvous.wait()
            return iosxe.collect_iosxe(host, **kwargs)

        self.host.side_effect = host_command
        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch("incidentpack.collectors.host.ThreadPoolExecutor") as host_pool,
            mock.patch("incidentpack.collectors.tcp.ThreadPoolExecutor") as tcp_pool,
        ):
            result = run_incident_pack(
                IncidentPackRequest(
                    target=HOST,
                    ports=[443],
                    non_interactive=True,
                    workers=2,
                    iosxe=True,
                    out_dir=folder,
                ),
                iosxe_collector=collect,
                progress_callback=lambda key, data: events.append((key, data)),
            )
        self.assertEqual(result.exit_code, 0)
        host_pool.assert_not_called()
        tcp_pool.assert_not_called()
        self.assertEqual(
            [e for e in events if e[0].startswith("iosxe")],
            [
                ("iosxe_started", {}),
                ("iosxe_completed", {"status": "success"}),
            ],
        )
