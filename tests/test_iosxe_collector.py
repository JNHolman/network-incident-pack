import json
import logging
import os
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from importlib.util import find_spec
from pathlib import Path
from time import monotonic
from unittest import mock

from incidentpack.collectors import iosxe
from incidentpack.reporting.snapshot import validate_evidence

HOST = "192.0.2.10"
ENV = {"IOSXE_USERNAME": "test-user", "IOSXE_PASSWORD": "fake-password"}
FIXTURES = Path(__file__).parent / "fixtures" / "iosxe"
OUTPUTS = [
    (FIXTURES / file).read_text()
    for file in ("interfaces/healthy.txt", "routes/default_route.txt", "bgp/established.txt")
]


class CollectorTests(unittest.TestCase):
    def collect(self, outputs, **kwargs):
        with mock.patch.object(iosxe, "_session") as session:
            connection = session.return_value.__enter__.return_value
            connection.send_command.side_effect = outputs
            result = iosxe.collect_iosxe(HOST, mock=False, **kwargs)
            session.assert_called_once()
            session.return_value.__exit__.assert_called_once()
            self.commands = connection.send_command.call_args_list
            return result

    def test_mock_never_looks_up_secrets_or_opens_a_session(self):
        with (
            mock.patch.object(iosxe, "_session") as session,
            mock.patch.object(iosxe, "_credentials") as secrets,
            mock.patch("socket.socket.connect") as connect,
        ):
            for mode in (True, None, 0):
                result = iosxe.collect_iosxe(HOST, mock=mode)
                self.assertEqual(result["status"], "skipped")
            session.assert_not_called()
            secrets.assert_not_called()
            connect.assert_not_called()

    def test_missing_extra(self):
        with mock.patch.dict(sys.modules, {"netmiko.channel": None}):
            result = iosxe.collect_iosxe(HOST, mock=False)
        self.assertEqual(result["error_type"], "dependency_missing")
        self.assertEqual(result["interfaces"]["status"], "skipped")

    def test_fixed_command_order_no_raw_transcript(self):
        result = self.collect(OUTPUTS)
        self.assertEqual(result["status"], "success")
        self.assertEqual(
            [c.args[0] for c in self.commands],
            [
                "show interfaces",
                "show ip route",
                "show ip bgp summary",
            ],
        )
        self.assertTrue(all(c.kwargs["read_timeout"] == 15 for c in self.commands))
        self.assertNotIn("PRIVATE-TRANSCRIPT", json.dumps(result))
        self.assertNotIn("stdout", json.dumps(result))

    def test_command_errors_continue_only_when_synchronized(self):
        for filename, reason in (
            ("failures/authorization_denied.txt", "authorization_denied"),
            ("failures/unsupported_command.txt", "unsupported_command"),
            ("interfaces/truncated.txt", "parse_error"),
        ):
            with self.subTest(filename=filename):
                result = self.collect([(FIXTURES / filename).read_text(), *OUTPUTS[1:]])
                self.assertEqual(result["interfaces"]["error_type"], reason)
                self.assertEqual(result["bgp"]["status"], "success")
                self.assertEqual(result["status"], "partial")

    def test_incomplete_routes_fail_only_the_route_section(self):
        truncated = OUTPUTS[1].rsplit("\n", 2)[0]
        result = self.collect([OUTPUTS[0], truncated, OUTPUTS[2]])
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["routes"]["error_type"], "parse_error")
        self.assertEqual(result["routes"]["items"], [])
        self.assertTrue(result["interfaces"]["items"])
        self.assertTrue(result["bgp"]["items"])

    def test_duplicate_identities_fail_only_the_affected_command(self):
        for index, section in ((0, "interfaces"), (2, "bgp")):
            with self.subTest(section=section):
                outputs = OUTPUTS.copy()
                outputs[index] += "\n" + (
                    outputs[index] if index == 0 else outputs[index].splitlines()[-1]
                )
                report = self.collect(outputs)
                validate_evidence(report)
                self.assertEqual(report["status"], "partial")
                self.assertEqual(report[section]["error_type"], "parse_error")
                self.assertFalse(report[section]["items"])
                for name, _ in iosxe.COMMANDS:
                    if name != section:
                        self.assertTrue(report[name]["items"])

    def test_not_configured_is_an_observation(self):
        result = self.collect([*OUTPUTS[:2], (FIXTURES / "bgp/not_configured.txt").read_text()])
        self.assertEqual(result["bgp"]["status"], "not_configured")
        self.assertEqual(result["status"], "success")

    def test_timeout_or_lost_connection_stops_commands_and_keeps_prior_rows(self):
        for error, code in (
            (TimeoutError("PRIVATE"), "command_timeout"),
            (EOFError("PRIVATE"), "connection_lost"),
            ("--More--", "truncated"),
            ("x" * (iosxe._MAX_BYTES + 1), "output_limit"),
        ):
            with self.subTest(code=code):
                result = self.collect([OUTPUTS[0], error])
                self.assertEqual(len(self.commands), 2)
                self.assertEqual(result["status"], "partial")
                self.assertTrue(result["interfaces"]["items"])
                self.assertEqual(result["routes"]["error_type"], code)
                self.assertEqual(result["bgp"]["status"], "skipped")
                self.assertNotIn("PRIVATE", json.dumps(result))

    def test_empty_output_and_row_limit(self):
        self.assertEqual(self.collect(["", "", ""])["status"], "failed")
        with mock.patch.object(iosxe, "MAX_ROWS", 1):
            result = self.collect(OUTPUTS)
        self.assertEqual(result["interfaces"]["error_type"], "output_limit")
        self.assertEqual(result["interfaces"]["items"], [])

    def test_timeout_and_host_validation_precede_ssh(self):
        with mock.patch.object(iosxe, "_session") as session:
            for kwargs in ({"budget": 181}, {"command_timeout": 0}, {"budget": True}):
                with self.assertRaises(ValueError):
                    iosxe.collect_iosxe(HOST, mock=False, **kwargs)
            with self.assertRaises(ValueError):
                iosxe.collect_iosxe("invalid\nhost", mock=False)
            session.assert_not_called()

    def test_budget_limits_read_and_skips_later_commands(self):
        with mock.patch.object(iosxe, "monotonic", side_effect=[0, 3, 4, 4, 6, 6]):
            result = self.collect(OUTPUTS, budget=5)
        self.assertEqual(self.commands, [mock.call("show interfaces", read_timeout=2)])
        self.assertEqual(result["error_type"], "budget_exhausted")
        self.assertEqual(result["status"], "partial")

    def test_credentials_require_one_method_and_explicit_trust_files_fail_closed(self):
        for env in (
            {},
            {**ENV, "IOSXE_KEY_FILE": "key"},
            {**ENV, "IOSXE_KEY_PASSPHRASE": "x"},
            {**ENV, "IOSXE_KNOWN_HOSTS": "/missing/known_hosts"},
        ):
            with (
                mock.patch.dict(os.environ, env, clear=True),
                self.assertRaises(iosxe._CollectionError),
            ):
                iosxe._credentials()
        with (
            tempfile.NamedTemporaryFile() as key,
            mock.patch.dict(
                os.environ,
                {
                    "IOSXE_USERNAME": "test-user",
                    "IOSXE_KEY_FILE": key.name,
                    "IOSXE_KEY_PASSPHRASE": "phrase",
                    "IOSXE_KNOWN_HOSTS": key.name,
                },
                clear=True,
            ),
        ):
            options = iosxe._credentials()
        self.assertIsNone(options["password"])
        self.assertEqual(options["key_file"], key.name)
        self.assertFalse(options["use_keys"])
        self.assertTrue(options["alt_host_keys"])
        self.assertFalse(options["system_host_keys"])


@unittest.skipUnless(find_spec("netmiko"), "requires the optional cisco extra")
class DriverTests(unittest.TestCase):
    def setUp(self):
        from netmiko.cisco.cisco_ios import CiscoIosSSH

        self.driver = CiscoIosSSH
        env = mock.patch.dict(os.environ, ENV, clear=True)
        env.start()
        self.addCleanup(env.stop)
        guard = mock.patch("socket.socket.connect", side_effect=AssertionError("real SSH"))
        self.connect = guard.start()
        self.addCleanup(guard.stop)

    def tearDown(self):
        self.connect.assert_not_called()

    def test_overlapping_sessions_keep_one_log_guard_until_last_disconnect(self):
        logger = logging.getLogger("netmiko")
        original = logger.filters.copy()
        entered, release = threading.Event(), threading.Event()

        def collect():
            with iosxe._session(HOST, monotonic() + 15):
                entered.set()
                self.assertTrue(release.wait(5))
                logger.debug("PRIVATE second session")

        with (
            mock.patch.object(self.driver, "establish_connection"),
            mock.patch.object(self.driver, "session_preparation"),
            self.assertLogs(logger, level="DEBUG") as captured,
            ThreadPoolExecutor(1) as pool,
        ):
            try:
                with iosxe._session(HOST, monotonic() + 15):
                    guards = set(logger.filters) - set(original)
                    second = pool.submit(collect)
                    self.assertTrue(entered.wait(5))
                    logger.debug("PRIVATE first session")
                # The driver removes its own SecretsFilter on disconnect.
                self.assertEqual(len(guards.intersection(logger.filters)), 1)
                logger.debug("unrelated")
            finally:
                release.set()
            second.result()
        self.assertEqual(original, logger.filters)
        self.assertEqual([r.getMessage() for r in captured.records], ["unrelated"])

    def test_authentication_and_host_key_failures_close_without_retry(self):
        from paramiko import (
            AuthenticationException,
            BadHostKeyException,
            RejectPolicy,
            SSHException,
        )

        changed_key = mock.Mock()
        changed_key.get_base64.return_value = "PRIVATE-KEY-MARKER"
        for error, code in (
            (AuthenticationException("PRIVATE"), "authentication_failed"),
            (SSHException("Server 'test' not found in known_hosts"), "host_key_rejected"),
            (BadHostKeyException(HOST, changed_key, mock.Mock()), "host_key_rejected"),
        ):
            with (
                mock.patch("paramiko.SSHClient.connect", autospec=True, side_effect=error) as call,
                mock.patch("paramiko.SSHClient.load_system_host_keys") as load,
                mock.patch("paramiko.SSHClient.close") as close,
            ):
                result = iosxe.collect_iosxe(HOST, mock=False)
                self.assertEqual(result["error_type"], code)
                self.assertNotIn("PRIVATE", json.dumps(result))
                call.assert_called_once()
                load.assert_called_once()
                close.assert_called()
                self.assertIsInstance(call.call_args.args[0]._policy, RejectPolicy)
                options = call.call_args.kwargs
                self.assertFalse(options["allow_agent"])
                self.assertFalse(options["look_for_keys"])
                self.assertEqual(options["timeout"], 5)
                self.assertEqual(options["banner_timeout"], 10)
                self.assertEqual(options["auth_timeout"], 10)

    def test_netmiko_reads_real_driver_with_simulated_channel(self):
        self.check_channel("lab-router#")

    def test_fragmented_output_with_prompt_in_description_keeps_all_interfaces(self):
        for prompt in ("lab-router#", "long.lab-router-name>"):
            with self.subTest(prompt=prompt):
                self.check_channel(prompt, fragmented=True)

    def check_channel(self, prompt, fragmented=False):
        channel = mock.Mock()
        pending = []
        sent = []

        def send(data):
            command = data.decode().strip()
            if command.startswith("show "):
                self.assertFalse(pending, "Next command sent before the prompt arrived")
                sent.append(command)
                output = OUTPUTS[len(sent) - 1]
                if fragmented and command == "show interfaces":
                    before, after = output.split("PRIVATE-TRANSCRIPT-MARKER")
                    # Pause after the description, then split the actual prompt.
                    pending.extend([
                        f"{command}\r\n{before}{prompt}".encode(),
                        None,
                        None,
                        f"{after}\r\n{prompt[:-1]}".encode(),
                        None,
                        prompt[-1].encode(),
                    ])
                    return
            else:
                self.assertIn(command, ("terminal width 511", "terminal length 0", ""))
                output = ""
            pending.append(f"{command}\r\n{output}\r\n{prompt}".encode())

        def ready():
            if pending and pending[0] is None:
                pending.pop(0)
                return False
            return bool(pending)

        def establish(session):
            session.remote_conn = channel

        channel.sendall.side_effect = send
        channel.recv_ready.side_effect = ready
        channel.recv.side_effect = lambda size: pending.pop(0)
        logger = logging.getLogger("netmiko")
        previous = list(logger.filters)
        with (
            mock.patch.object(self.driver, "establish_connection", establish),
            self.assertNoLogs("netmiko", level="DEBUG"),
        ):
            result = iosxe.collect_iosxe(HOST, mock=False)
        self.assertEqual(result["status"], "success", result)
        ethernet, loopback = result["interfaces"]["items"]
        self.assertEqual(ethernet["crc_errors"], 0)
        self.assertEqual(loopback["name"], "Loopback0")
        self.assertFalse(pending)
        self.assertEqual(sent, ["show interfaces", "show ip route", "show ip bgp summary"])
        self.assertEqual(logger.filters, previous)
        channel.close.assert_called_once()

    def test_netmiko_rejects_unexpected_writes_and_excess_output(self):
        for case, expected in (("unexpected", "unexpected_command"), ("overflow", "output_limit")):
            with self.subTest(case=case):
                channel = mock.Mock()

                def establish(session):
                    session.remote_conn = channel

                def prepare(session):
                    session.set_base_prompt()
                    if case == "unexpected":
                        session.write_channel("unexpected input\n")

                channel.recv_ready.return_value = True
                channel.recv.return_value = b"PRIVATE" * 100
                with (
                    mock.patch.object(self.driver, "establish_connection", establish),
                    mock.patch.object(self.driver, "find_prompt", return_value="lab-router#"),
                    mock.patch.object(self.driver, "session_preparation", prepare),
                    mock.patch.object(iosxe, "_MAX_BYTES", 500),
                ):
                    result = iosxe.collect_iosxe(HOST, mock=False)
                self.assertEqual(result["error_type"], expected)
                self.assertNotIn("PRIVATE", json.dumps(result))
                if case == "unexpected":
                    channel.sendall.assert_not_called()
                else:
                    channel.recv.assert_called_once()
                channel.close.assert_called_once()


class IsolationTests(unittest.TestCase):
    def test_mock_application_and_ticket_renderer_do_not_forward_device_transcripts(self):
        from incidentpack.application import IncidentPackRequest, run_incident_pack
        from incidentpack.evidence import mock_evidence

        ticket = mock.Mock()
        ticket.add_work_notes.return_value.number = "INC123"
        env = {
            "SERVICENOW_URL": "https://example.test",
            "SERVICENOW_USER": "test",
            "SERVICENOW_PASSWORD": "fake",
        }

        def builder(**kwargs):
            evidence = mock_evidence(**kwargs)
            # A custom builder can add local-only data to an otherwise valid envelope.
            evidence["device_evidence"] = iosxe.empty_iosxe_report(
                status="skipped", error_type="mock_mode"
            )
            evidence["device_evidence"]["raw"] = OUTPUTS[0]
            return evidence

        with (
            tempfile.TemporaryDirectory() as tmpdir,
            mock.patch.dict(os.environ, env),
            mock.patch.object(iosxe, "_session") as session,
            mock.patch("socket.socket.connect") as connect,
        ):
            result = run_incident_pack(
                IncidentPackRequest(
                    target=HOST, mock=True, out_dir=tmpdir, servicenow_update="INC123"
                ),
                mock_builder=builder,
                servicenow_client_factory=lambda _: ticket,
            )
        self.assertEqual(result.exit_code, 0)
        self.assertIn("PRIVATE-TRANSCRIPT", result.evidence["device_evidence"]["raw"])
        session.assert_not_called()
        connect.assert_not_called()
        ticket.add_work_notes.assert_called_once()
        notes = ticket.add_work_notes.call_args.args[1]
        self.assertIn("Incident Evidence Pack", notes)
        self.assertNotIn("PRIVATE-TRANSCRIPT", notes)
        self.assertNotIn("GigabitEthernet1", notes)
