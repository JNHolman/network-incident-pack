import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from incidentpack.cli import main
from incidentpack.collectors import iosxe
from incidentpack.investigation_scenarios import SCENARIOS
from incidentpack.reporting.snapshot import load_snapshot, publish

FIXTURES = Path(__file__).parent / "fixtures" / "iosxe"


class SnapshotCLI(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.config = self.root / "config.json"
        self.inventory = {
            "snapshot": {"devices": ["edge", "core"]},
            "devices": {
                "edge": {"address": "192.0.2.1", "netbox_id": 1},
                "core": {"address": "192.0.2.2", "netbox_id": 2},
                "other": {"address": "192.0.2.9", "netbox_id": 9},
            },
        }
        self.config.write_text(json.dumps(self.inventory))
        self.flags = ["--config", str(self.config)]
        self.guard = self.stub("socket.socket.connect", side_effect=AssertionError("live IO"))
        self.session = self.stub("incidentpack.collectors.iosxe._session")
        self.http = self.stub("incidentpack.integrations.http.JsonApiClient.request_json")
        self.ticket = self.stub("incidentpack.application.ServiceNowClient")
        self.env = patch.dict(
            os.environ, {"NETBOX_URL": "https://example.test", "NETBOX_TOKEN": "PRIVATE"}
        )
        self.env.start()
        self.addCleanup(self.env.stop)

    def stub(self, name, **kwargs):
        wrapped = patch(name, **kwargs)
        self.addCleanup(wrapped.stop)
        return wrapped.start()

    def tearDown(self):
        self.guard.assert_not_called()
        self.ticket.assert_not_called()

    def run_cli(self, dest, *args, expected=0):
        output = io.StringIO()
        path = self.root / dest
        with redirect_stdout(output), redirect_stderr(output):
            try:
                code = main([*args, "--out-dir", str(path)])
            except SystemExit as error:
                code = error.code
        self.assertEqual(code, expected, output.getvalue())
        self.assertNotIn("PRIVATE", output.getvalue())
        return path

    def test_end_to_end_collector_topology_and_offline_replay(self):
        sync = threading.Barrier(2, timeout=5)
        failed = False
        calls = []

        def session(host, deadline):
            def show(command, read_timeout):
                calls.append((host, command, read_timeout))
                if command == "show interfaces":
                    sync.wait()
                    content = (FIXTURES / "interfaces/healthy.txt").read_text()
                    if failed:
                        return content.replace(
                            "is up, line protocol is up", "is down, line protocol is down", 1
                        )
                    return content
                if command == "show ip route":
                    if failed and host.endswith(".2"):
                        return "Gateway of last resort is not set"
                    return (FIXTURES / "routes/default_route.txt").read_text()
                return (FIXTURES / "bgp/established.txt").read_text()

            channel = MagicMock()
            channel.__enter__.return_value.send_command.side_effect = show
            return channel

        def api(method, url, headers, params):
            self.assertEqual(method, "GET")
            if url.endswith("/devices/"):
                row = {"id": params["id"], "primary_ip4": {"address": "192.0.2.9/24"}}
            else:

                def end(i):
                    return {
                        "id": i * 10,
                        "device": {"id": i},
                        "name": "GigabitEthernet1",
                        "description": "PRIVATE",
                    }

                number = params["device_id"]
                row = {
                    **end(number),
                    "link_peers": [end(3 - number)],
                    "link_peers_type": "dcim.interface",
                }
            return {"count": 1, "next": None, "results": [row]}

        self.session.side_effect = session
        self.http.side_effect = api
        flags = [*self.flags, "--workers", "2", "--netbox-topology", "--iosxe-timeout", "7"]
        dest = self.run_cli("good", "snapshot", *flags)
        (baseline,) = dest.glob("snapshot-*.json")
        original = baseline.read_bytes()
        failed = True
        out = self.run_cli(
            "incident", "investigate", "--baseline", str(baseline), *flags, expected=3
        )
        (current,) = out.glob("snapshot-*.json")
        data = load_snapshot(current)
        self.assertEqual([d["name"] for d in data["devices"]], ["edge", "core"])
        self.assertEqual(len(data["topology"]["links"]), 1)
        self.assertEqual(self.session.call_count, 4)
        self.assertEqual({c[0] for c in calls}, {"192.0.2.1", "192.0.2.2"})
        for host in ("192.0.2.1", "192.0.2.2"):
            self.assertEqual(
                [(cmd, t) for h, cmd, t in calls if h == host],
                [(cmd, 7) for _, cmd in iosxe.COMMANDS] * 2,
            )
        for file in out.iterdir():
            self.assertNotIn("PRIVATE", file.read_text())
            if os.name == "posix":
                self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        if os.name == "posix":
            self.assertEqual(out.stat().st_mode & 0o777, 0o700)
        (report,) = out.glob("investigation-*.json")
        results = json.loads(report.read_text())
        self.assertEqual(results["severity"], "critical")
        self.assertEqual(results["probable_causes"][0]["confidence"], "high")
        self.assertIn("Shared link", report.with_suffix(".md").read_text())
        self.http.reset_mock()
        self.session.reset_mock()
        replay = self.run_cli(
            "replay", "compare", "--baseline", str(baseline), "--current", str(current), expected=3
        )
        self.assertEqual(original, baseline.read_bytes())
        self.assertEqual(results, json.loads(next(replay.glob("*.json")).read_text()))
        self.http.assert_not_called()
        self.session.assert_not_called()

    def test_one_session_fails_next_device_still_runs(self):
        session = MagicMock()
        session.__enter__.return_value.send_command.side_effect = [
            (FIXTURES / "interfaces/healthy.txt").read_text(),
            "Gateway of last resort is not set",
            "% BGP not active",
        ]
        self.session.side_effect = [TimeoutError("PRIVATE"), session]
        out = self.run_cli("partial", "snapshot", *self.flags, "--workers", "1", expected=1)
        doc = load_snapshot(next(out.glob("*.json")))
        self.assertEqual(doc["coverage"]["success"], 1)
        self.assertEqual(doc["devices"][0]["evidence"]["error_type"], "connection_timeout")
        self.assertEqual(doc["topology"]["status"], "disabled")
        self.http.assert_not_called()
        self.assertNotIn("PRIVATE", str(doc))

    def test_no_success_or_invalid_evidence_never_returns_success(self):
        bad = iosxe.empty_iosxe_report(status="failed", error_type="session_error")
        bad["raw"] = "PRIVATE"
        with patch.object(iosxe, "collect_iosxe", side_effect=[bad, RuntimeError("PRIVATE")]):
            out = self.run_cli("failed", "snapshot", *self.flags, expected=1)
        doc = load_snapshot(next(out.glob("*.json")))
        self.assertEqual(doc["coverage"]["failed"], 2)
        self.assertNotIn("PRIVATE", str(doc))

    def test_mock_skips_credentials_and_connections(self):
        with (
            patch.object(iosxe, "_credentials") as credentials,
            patch("incidentpack.snapshot.NetBoxSettings.from_env") as settings,
            patch.object(iosxe, "collect_iosxe") as collector,
        ):
            out = self.run_cli("mock", "snapshot", *self.flags, "--mock", "--netbox-topology")
            data = load_snapshot(next(out.glob("*.json")))
            self.assertEqual(data["coverage"]["skipped"], 2)
            self.assertEqual(data["topology"]["status"], "skipped")
            credentials.assert_not_called()
            settings.assert_not_called()
            collector.assert_not_called()
        self.http.assert_not_called()
        self.session.assert_not_called()

    def test_ten_deterministic_scenarios_through_investigate(self):
        cases = {
            "healthy": (0, None),
            "bgp-loss": (3, "BGP_ADJACENCY_LOST"),
            "missing-route": (3, "ROUTE_MISSING"),
            "interface-down": (3, "INTERFACE_DOWN"),
            "errors": (3, "INTERFACE_ERRORS_INCREASED"),
            "downstream": (3, "BGP_ADJACENCY_LOST"),
            "counter-reset": (0, "COUNTER_RESET_OR_WRAP"),
            "netbox-unavailable": (1, None),
            "partial": (1, "COLLECTION_INCOMPLETE"),
            "independent": (3, "INTERFACE_DOWN"),
        }
        self.assertEqual(set(SCENARIOS), set(cases))
        for scenario, (code, rule) in cases.items():
            with self.subTest(scenario=scenario):
                out = self.run_cli(
                    scenario, "investigate", "--mock", "--mock-scenario", scenario, expected=code
                )
                report = json.loads(next(out.glob("investigation-*.json")).read_text())
                self.assertEqual(report["mode"], "synthetic")
                if rule:
                    self.assertIn(rule, [f["rule"] for f in report["observations"]])
                else:
                    self.assertFalse(report["observations"])
        self.http.assert_not_called()
        self.session.assert_not_called()

    def test_bad_inputs_fail_before_io(self):
        for args in (
            ["--workers", "17"],
            ["--iosxe-budget", "181"],
            ["--iosxe-timeout", "0"],
            ["--servicenow-update", "INC1"],
        ):
            self.run_cli("bad", "snapshot", *self.flags, *args, expected=2)
        for names in ([], ["edge", "edge"], ["unknown"]):
            self.inventory["snapshot"]["devices"] = names
            self.config.write_text(json.dumps(self.inventory))
            self.run_cli("bad", "snapshot", *self.flags, expected=2)
        self.config.write_text('{"snapshot_schema_version":1,"PRIVATE":true}')
        self.run_cli("bad", "investigate", *self.flags, "--baseline", str(self.config), expected=2)
        self.http.assert_not_called()
        self.session.assert_not_called()

    def test_publication_failure_and_collision_do_not_overwrite(self):
        target = self.root / "kept.json"
        publish(target, {"first": True})
        with self.assertRaises(FileExistsError):
            publish(target, {"second": True})
        self.assertEqual(json.loads(target.read_text()), {"first": True})
        with patch("incidentpack.reporting.snapshot.os.link", side_effect=OSError("PRIVATE")):
            out = self.run_cli("fail", "snapshot", *self.flags, "--mock", expected=1)
        self.assertEqual(list(out.iterdir()), [])

    def test_concurrent_publication_yields_one_whole_artifact(self):
        from concurrent.futures import ThreadPoolExecutor

        path = self.root / "snapshot.json"

        def writer(number):
            try:
                publish(path, {"writer": number})
                return number
            except FileExistsError:
                return None

        with ThreadPoolExecutor(max_workers=5) as pool:
            winners = [i for i in pool.map(writer, range(10)) if i is not None]
        self.assertEqual(winners, [json.loads(path.read_text())["writer"]])

    def test_duplicate_inventory_bindings_stop_before_network(self):
        for field, duplicate in (("address", "192.0.2.1"), ("netbox_id", 1), ("netbox_id", True)):
            self.inventory["devices"]["core"] = {
                "address": "192.0.2.2",
                "netbox_id": 2,
                field: duplicate,
            }
            self.config.write_text(json.dumps(self.inventory))
            self.run_cli("bad", "snapshot", *self.flags, "--netbox-topology", expected=2)
        self.session.assert_not_called()
        self.http.assert_not_called()

    def test_duplicate_device_keys_rejected_before_target_selection(self):
        for suffix, text in (
            (
                ".json",
                '{"snapshot":{"devices":["edge"]},"devices":{'
                '"edge":{"address":"192.0.2.1"},"edge":{"address":"192.0.2.2"}}}',
            ),
            (
                ".yaml",
                "snapshot: {devices: [edge]}\ndevices:\n"
                "  edge: {address: 192.0.2.1}\n  edge: {address: 192.0.2.2}\n",
            ),
        ):
            path = self.config.with_suffix(suffix)
            path.write_text(text)
            self.run_cli("bad", "snapshot", "--config", str(path), "--netbox-topology", expected=2)
        self.session.assert_not_called()
        self.http.assert_not_called()

    def test_bad_netbox_settings_preserve_observations(self):
        from incidentpack.investigation_scenarios import scenario_snapshot

        rows = [d["evidence"] for d in scenario_snapshot("healthy")["devices"]]
        with (
            patch.dict(os.environ, {"NETBOX_URL": "http://example.test"}),
            patch.object(iosxe, "collect_iosxe", side_effect=rows),
        ):
            out = self.run_cli(
                "no-inventory", "snapshot", *self.flags, "--netbox-topology", expected=1
            )
        doc = load_snapshot(next(out.glob("*.json")))
        self.assertEqual(doc["coverage"]["success"], 2)
        self.assertEqual(doc["topology"]["status"], "unavailable")
        self.http.assert_not_called()

    def test_saved_examples_replay_exactly_without_inventory(self):
        examples = Path(__file__).parent.parent / "examples" / "investigation"
        out = self.run_cli(
            "replay",
            "compare",
            "--baseline",
            str(examples / "baseline.json"),
            "--current",
            str(examples / "incident.json"),
            expected=3,
        )
        self.assertEqual(
            next(out.glob("*.md")).read_text(), (examples / "downstream.md").read_text()
        )
        self.session.assert_not_called()
        self.http.assert_not_called()

    def test_mock_inventory_investigation_returns_skipped_coverage(self):
        out = self.run_cli("mock", "snapshot", *self.flags, "--mock")
        saved = next(out.glob("*.json"))
        result = self.run_cli(
            "incident",
            "investigate",
            *self.flags,
            "--mock",
            "--netbox-topology",
            "--baseline",
            str(saved),
        )
        report = json.loads(next(result.glob("investigation-*.json")).read_text())
        self.assertEqual(report["coverage"]["skipped"], 2)
        self.assertFalse(report["observations"])
        self.http.assert_not_called()
        self.session.assert_not_called()
