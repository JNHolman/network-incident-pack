import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import requests

from incidentpack.application import IncidentPackRequest, ReportOutputError, run_incident_pack
from incidentpack.evidence import mock_evidence
from incidentpack.integrations.azure import AzureError, AzureNicContext, AzureVmContext
from incidentpack.integrations.netbox import NetBoxDevice
from incidentpack.integrations.servicenow import ServiceNowDeliveryUncertain, ServiceNowError
from incidentpack.reporting import ReportValidationError

_CREDENTIAL_ENV_NAMES = (
    "AZURE_ACCESS_TOKEN",
    "NETBOX_TOKEN",
    "SERVICENOW_USER",
    "SERVICENOW_PASSWORD",
    "IOSXE_USERNAME",
    "IOSXE_PASSWORD",
    "IOSXE_KEY_FILE",
    "IOSXE_KEY_PASSPHRASE",
)


class ApplicationServiceTests(unittest.TestCase):
    def test_environment_credentials_redacted_in_reports_and_servicenow_patch(self):
        evidence = mock_evidence("localhost", None, [443])
        quoted = {name.lower(): 'quoted "PRIVATE" value' for name in _CREDENTIAL_ENV_NAMES}
        evidence["commands"][0]["stdout"] = "\n".join(
            [f"export {name}=PRIVATE" for name in _CREDENTIAL_ENV_NAMES]
            + [json.dumps(quoted), "NETBOX_URL=https://example.test", "IOSXE_KNOWN_HOSTS=trusted"]
        )
        env = {
            "SERVICENOW_URL": "https://example.test",
            "SERVICENOW_USER": "user",
            "SERVICENOW_PASSWORD": "test",
        }
        incident = {"sys_id": "abc123", "number": "INC123"}
        lookup = mock.Mock(status_code=200)
        lookup.json.return_value = {"result": [incident]}
        updated = mock.Mock(status_code=200)
        updated.json.return_value = {"result": incident}
        with (
            tempfile.TemporaryDirectory() as out,
            mock.patch.dict(os.environ, env),
            mock.patch("requests.Session.request", side_effect=[lookup, updated]) as request,
        ):
            result = run_incident_pack(
                IncidentPackRequest(
                    target="localhost", mock=True, out_dir=out, servicenow_update="INC123"
                ),
                mock_builder=lambda **_: evidence,
            )
            self.assertEqual([call.args[0] for call in request.call_args_list], ["GET", "PATCH"])
            self.assertEqual(result.evidence["integrations"]["servicenow"]["status"], "updated")
            for text in (
                result.evidence["commands"][0]["stdout"],
                Path(result.output_paths["json"]).read_text(),
                Path(result.output_paths["md"]).read_text(),
                request.call_args.kwargs["json"]["work_notes"],
            ):
                self.assertNotIn("PRIVATE", text)
                self.assertEqual(text.count("[REDACTED]"), 2 * len(_CREDENTIAL_ENV_NAMES))
                self.assertIn("NETBOX_URL=https://example.test", text)
                self.assertIn("IOSXE_KNOWN_HOSTS=trusted", text)

    def test_nested_environment_credentials_block_reports_and_servicenow_lookup(self):
        for name in _CREDENTIAL_ENV_NAMES:
            with (
                self.subTest(name=name),
                tempfile.TemporaryDirectory() as out,
                mock.patch("requests.Session.request") as request,
            ):
                evidence = mock_evidence("localhost", None, [443])
                evidence["extra"] = [{"nested": {name.lower(): "PRIVATE"}}]
                with self.assertRaisesRegex(ReportValidationError, "forbidden secret-bearing"):
                    run_incident_pack(
                        IncidentPackRequest(
                            target="localhost", mock=True, out_dir=out, servicenow_update="INC123"
                        ),
                        mock_builder=lambda **_: evidence,
                    )
                request.assert_not_called()
                self.assertFalse(list(Path(out).iterdir()))

    def test_azure_data_is_checked_before_servicenow_and_uncertainty_is_persisted(self):
        env = {
            "AZURE_ACCESS_TOKEN": "test",
            "SERVICENOW_URL": "https://example.test",
            "SERVICENOW_USER": "api-user",
            "SERVICENOW_PASSWORD": "test",
        }
        azure = mock.Mock()
        context = azure.get_vm_context.return_value
        context.name = "test-vm"
        ticket = mock.Mock()
        ticket.add_work_notes.side_effect = ServiceNowDeliveryUncertain("timeout")
        with tempfile.TemporaryDirectory() as tmpdir, mock.patch.dict(os.environ, env):
            request = IncidentPackRequest(
                target="localhost",
                mock=True,
                out_dir=tmpdir,
                azure_vm_resource_id="vm",
                servicenow_update="INC123",
            )

            def run():
                return run_incident_pack(
                    request,
                    azure_client_factory=lambda _: azure,
                    servicenow_client_factory=lambda _: ticket,
                )

            context.to_report.return_value = {"token": "forbidden"}
            with self.assertRaises(ReportValidationError):
                run()
            ticket.add_work_notes.assert_not_called()

            context.to_report.return_value = {"name": "test-vm", "vm_size": "token=synthetic"}
            for failure in (None, AzureError("token=synthetic")):
                with self.subTest(failure=failure), self.assertLogs(
                    "incidentpack.application", level="ERROR"
                ) as logs:
                    azure.get_vm_context.side_effect = failure
                    ticket.reset_mock()
                    result = run()
                    ticket.add_work_notes.assert_called_once()
                    notes = ticket.add_work_notes.call_args.args[1]
                    self.assertIn("[REDACTED]", notes)
                    self.assertNotIn("synthetic", notes)
                    self.assertEqual(result.exit_code, 1)
                    payload = json.loads(Path(result.output_paths["json"]).read_text())
                    update = payload["integrations"]["servicenow"]
                    self.assertEqual(update["status"], "uncertain")
                    self.assertEqual(update["incident"], "INC123")
                    markdown = Path(result.output_paths["md"]).read_text()
                    self.assertIn("**UNCERTAIN**", markdown)
                    self.assertIn("before retrying", markdown)
                    self.assertIn("uncertain", " ".join(logs.output))

    def test_api_error_body_never_reaches_logs_reports_or_ticket(self):
        env = {
            "AZURE_ACCESS_TOKEN": "test",
            "SERVICENOW_URL": "https://example.test",
            "SERVICENOW_USER": "user",
            "SERVICENOW_PASSWORD": "test",
        }
        ticket = mock.Mock()
        ticket.add_work_notes.return_value.number = "INC123"
        with (
            tempfile.TemporaryDirectory() as out,
            mock.patch.dict(os.environ, env),
            mock.patch("requests.Session.request") as request,
            self.assertLogs("incidentpack.application", "ERROR") as logs,
        ):
            request.return_value.status_code = 403
            request.return_value.text = '{"access_token":"PRIVATE","other":"SENSITIVE"}'
            result = run_incident_pack(
                IncidentPackRequest(
                    target="localhost",
                    mock=True,
                    out_dir=out,
                    servicenow_update="INC123",
                    azure_vm_resource_id="/subscriptions/a/resourceGroups/b/providers/"
                    "Microsoft.Compute/virtualMachines/c",
                ),
                servicenow_client_factory=lambda _: ticket,
            )
            for dest in (
                *logs.output,
                ticket.add_work_notes.call_args.args[1],
                *(Path(path).read_text() for path in result.output_paths.values()),
            ):
                self.assertIn("HTTP 403", dest)
                self.assertNotIn("PRIVATE", dest)
                self.assertNotIn("SENSITIVE", dest)

    def test_transport_errors_do_not_reach_ticket_logs_or_reports(self):
        env = {
            "AZURE_ACCESS_TOKEN": "test",
            "SERVICENOW_URL": "https://example.test",
            "SERVICENOW_USER": "user",
            "SERVICENOW_PASSWORD": "test",
        }
        lookup = mock.Mock(status_code=200)
        lookup.json.return_value = {"result": [{"sys_id": "abc123", "number": "INC123"}]}
        with (
            tempfile.TemporaryDirectory() as out,
            mock.patch.dict(os.environ, env),
            mock.patch("requests.Session.request") as request,
            self.assertLogs("incidentpack", "WARNING") as logs,
        ):
            request.side_effect = [
                requests.exceptions.InvalidHeader("PRIVATE Azure detail"),
                lookup,
                requests.Timeout("PRIVATE ticket detail"),
            ]
            result = run_incident_pack(
                IncidentPackRequest(
                    target="localhost",
                    mock=True,
                    out_dir=out,
                    servicenow_update="INC123",
                    azure_vm_resource_id="/subscriptions/a/resourceGroups/b/providers/"
                    "Microsoft.Compute/virtualMachines/c",
                )
            )
            self.assertEqual(
                [call.args[0] for call in request.call_args_list], ["GET", "GET", "PATCH"]
            )
            self.assertEqual(result.evidence["integrations"]["servicenow"]["status"], "uncertain")
            notes = request.call_args.kwargs["json"]["work_notes"]
            self.assertIn("InvalidHeader", notes)
            for dest in (
                *logs.output,
                notes,
                *(Path(p).read_text() for p in result.output_paths.values()),
            ):
                self.assertNotIn("PRIVATE", dest)

    def test_invalid_utf8_in_rendered_or_json_only_evidence_prevents_ticket(self):
        for field in ("stdout", "json_only"):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as out:
                evidence = mock_evidence("localhost", None, [443])
                evidence["commands"][0][field] = "PRIVATE\ud800"
                factory = mock.Mock()
                factory.return_value.add_work_notes.return_value.number = "INC123"
                with mock.patch("incidentpack.application.ServiceNowSettings.from_env"):
                    with self.assertRaisesRegex(ReportOutputError, "not attempted"):
                        run_incident_pack(
                            IncidentPackRequest(
                                target="localhost",
                                mock=True,
                                out_dir=out,
                                servicenow_update="INC123",
                            ),
                            mock_builder=lambda **_: evidence,
                            servicenow_client_factory=factory,
                        )
                factory.assert_not_called()
                self.assertFalse(list(Path(out).iterdir()))

    def test_invalid_rendered_note_prevents_ticket_even_with_valid_json(self):
        factory = mock.Mock()
        factory.return_value.add_work_notes.return_value.number = "INC123"
        with (
            tempfile.TemporaryDirectory() as out,
            mock.patch("incidentpack.application.build_markdown", return_value="invalid\ud800"),
            mock.patch("incidentpack.application.ServiceNowSettings.from_env") as settings,
        ):
            with self.assertRaisesRegex(ReportOutputError, "not attempted"):
                run_incident_pack(
                    IncidentPackRequest(
                        target="localhost", mock=True, out_dir=out, servicenow_update="INC123"
                    ),
                    servicenow_client_factory=factory,
                )
            settings.assert_not_called()
            factory.assert_not_called()

    def test_folded_authorization_never_reaches_reports_or_notes(self):
        evidence = mock_evidence("localhost", None, [443])
        evidence["commands"][0]["stdout"] = "Authorization: Bearer\r\n\tPRIVATE\nlink up"
        ticket = mock.Mock()
        ticket.add_work_notes.return_value.number = "INC123"
        with tempfile.TemporaryDirectory() as out, mock.patch(
            "incidentpack.application.ServiceNowSettings.from_env"
        ):
            result = run_incident_pack(
                IncidentPackRequest(
                    target="localhost", mock=True, out_dir=out, servicenow_update="INC123"
                ),
                mock_builder=lambda **_: evidence,
                servicenow_client_factory=lambda _: ticket,
            )
            ticket.add_work_notes.assert_called_once()
            for text in (
                ticket.add_work_notes.call_args.args[1],
                result.evidence["commands"][0]["stdout"],
                *(Path(path).read_text() for path in result.output_paths.values()),
            ):
                self.assertNotIn("PRIVATE", text)
                self.assertIn("link up", text)

    def test_completion_callback_failure_preserves_delivery_and_saved_reports(self):
        for status, failure in (
            ("updated", None),
            ("uncertain", ServiceNowDeliveryUncertain("timeout")),
            ("failed", ServiceNowError("rejected")),
        ):
            with (
                self.subTest(status=status),
                tempfile.TemporaryDirectory() as out,
                mock.patch("incidentpack.application.ServiceNowSettings.from_env"),
            ):
                ticket = mock.Mock()
                ticket.add_work_notes.return_value.number = "INC123"
                ticket.add_work_notes.side_effect = failure
                paths = {}

                def progress(event, payload):
                    if event == "report_completed":
                        paths.update(payload["output_paths"])
                        raise RuntimeError("PRIVATE callback details")

                with self.assertRaises(ReportOutputError) as caught:
                    run_incident_pack(
                        IncidentPackRequest(
                            target="localhost", mock=True, out_dir=out, servicenow_update="INC123"
                        ),
                        servicenow_client_factory=lambda _: ticket,
                        progress_callback=progress,
                    )
                ticket.add_work_notes.assert_called_once()
                message = str(caught.exception)
                self.assertIn("Reports written", message)
                self.assertIn(f"ServiceNow update {status}.", message)
                self.assertEqual("before retrying" in message, status != "failed")
                self.assertNotIn("PRIVATE", message)
                saved = json.loads(Path(paths["json"]).read_text())
                self.assertEqual(saved["integrations"]["servicenow"]["status"], status)
                self.assertIn(f"**{status.upper()}**", Path(paths["md"]).read_text())

    def test_mock_workflow_runs_without_argparse(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            result = run_incident_pack(
                IncidentPackRequest(
                    target="10.20.30.40",
                    dns_name="app.example.com",
                    ports=[443, 22],
                    mock=True,
                    non_interactive=True,
                    out_dir=tmpdir,
                )
            )
            self.assertEqual(result.exit_code, 0)
            self.assertEqual(result.evidence["meta"]["target"], "10.20.30.40")
            self.assertTrue(Path(result.output_paths["json"]).exists())
            self.assertTrue(Path(result.output_paths["md"]).exists())

    def test_netbox_client_factory_is_injectable(self):
        client = mock.Mock()
        client.get_device.return_value = NetBoxDevice(
            name="edge-01",
            address="10.20.0.1",
            dns_name="edge-01.example.com",
            site="Louisville",
            role="edge-router",
        )
        factory = mock.Mock(return_value=client)
        env = {"NETBOX_URL": "https://netbox.example.com", "NETBOX_TOKEN": "demo-token"}
        with tempfile.TemporaryDirectory() as tmpdir, mock.patch.dict(os.environ, env, clear=False):
            result = run_incident_pack(
                IncidentPackRequest(
                    netbox_device="edge-01",
                    ports=[443],
                    mock=True,
                    non_interactive=True,
                    out_dir=tmpdir,
                ),
                netbox_client_factory=factory,
            )
        self.assertEqual(result.evidence["meta"]["target"], "10.20.0.1")
        self.assertEqual(result.evidence["inventory"]["source"], "netbox")
        factory.assert_called_once()
        client.get_device.assert_called_once_with("edge-01")

    def test_servicenow_client_factory_is_injectable(self):
        client = mock.Mock()
        client.add_work_notes.return_value = mock.Mock(number="INC0012345")
        factory = mock.Mock(return_value=client)
        env = {
            "SERVICENOW_URL": "https://instance.service-now.com",
            "SERVICENOW_USER": "api-user",
            "SERVICENOW_PASSWORD": "demo-password",
        }
        with tempfile.TemporaryDirectory() as tmpdir, mock.patch.dict(os.environ, env, clear=False):
            result = run_incident_pack(
                IncidentPackRequest(
                    target="1.1.1.1",
                    ports=[443],
                    mock=True,
                    non_interactive=True,
                    out_dir=tmpdir,
                    servicenow_update="INC0012345",
                ),
                servicenow_client_factory=factory,
            )
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(
            result.evidence["integrations"]["servicenow"],
            {"status": "updated", "incident": "INC0012345"},
        )
        client.add_work_notes.assert_called_once()

    def test_servicenow_failure_preserves_report_and_nonzero_result(self):
        client = mock.Mock()
        client.add_work_notes.side_effect = ServiceNowError("API unavailable")
        env = {
            "SERVICENOW_URL": "https://instance.service-now.com",
            "SERVICENOW_USER": "api-user",
            "SERVICENOW_PASSWORD": "demo-password",
        }
        with tempfile.TemporaryDirectory() as tmpdir, mock.patch.dict(os.environ, env, clear=False):
            result = run_incident_pack(
                IncidentPackRequest(
                    target="1.1.1.1",
                    ports=[443],
                    mock=True,
                    non_interactive=True,
                    out_dir=tmpdir,
                    servicenow_update="INC0012345",
                ),
                servicenow_client_factory=lambda settings: client,
            )
            payload = json.loads(Path(result.output_paths["json"]).read_text(encoding="utf-8"))
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(payload["integrations"]["servicenow"]["status"], "failed")
        self.assertIn("API unavailable", payload["integrations"]["servicenow"]["error"])

    def test_live_collector_can_be_injected_for_application_test(self):
        calls = []

        def fake_live_collector(**kwargs):
            calls.append(kwargs)
            from incidentpack.evidence import mock_evidence

            evidence = mock_evidence(
                kwargs["target"],
                kwargs["dns_name"],
                kwargs["ports"],
                inventory=kwargs["inventory"],
                timeout=kwargs["timeout"],
                tcp_timeout=kwargs["tcp_timeout"],
                tcp_attempts=kwargs["tcp_attempts"],
                max_workers=kwargs["max_workers"],
            )
            evidence["meta"]["mode"] = "live"
            return evidence

        with tempfile.TemporaryDirectory() as tmpdir:
            result = run_incident_pack(
                IncidentPackRequest(
                    target="1.1.1.1",
                    ports=[443],
                    non_interactive=True,
                    out_dir=tmpdir,
                ),
                live_collector=fake_live_collector,
            )
        self.assertEqual(result.evidence["meta"]["mode"], "live")
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0]["non_interactive"])

    def test_azure_enrichment_is_injectable_and_report_safe(self):
        context = AzureVmContext(
            name="ip-lab-vm",
            resource_group="incident-pack-lab",
            location="eastus",
            vm_size="Standard_B1s",
            provisioning_state="Succeeded",
            power_state="running",
            nics=[
                AzureNicContext(
                    name="ip-lab-nic",
                    private_ips=["10.10.1.4"],
                    public_ips=["20.30.40.50"],
                    virtual_networks=["ip-lab-vnet"],
                    subnets=["default"],
                    network_security_group="ip-lab-nsg",
                )
            ],
        )
        client = mock.Mock()
        client.get_vm_context.return_value = context
        env = {"AZURE_ACCESS_TOKEN": "temporary-arm-token"}
        resource_id = (
            "/subscriptions/00000000-0000-0000-0000-000000000000/"
            "resourceGroups/incident-pack-lab/providers/Microsoft.Compute/virtualMachines/ip-lab-vm"
        )
        with tempfile.TemporaryDirectory() as tmpdir, mock.patch.dict(os.environ, env, clear=False):
            result = run_incident_pack(
                IncidentPackRequest(
                    target="20.30.40.50",
                    ports=[22],
                    mock=True,
                    non_interactive=True,
                    out_dir=tmpdir,
                    azure_vm_resource_id=resource_id,
                ),
                azure_client_factory=lambda settings: client,
            )
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.evidence["cloud"]["provider"], "azure")
        self.assertEqual(result.evidence["integrations"]["azure"]["status"], "enriched")
        self.assertNotIn("temporary-arm-token", str(result.evidence))
        self.assertNotIn("00000000-0000-0000-0000-000000000000", str(result.evidence))

    def test_azure_enrichment_failure_preserves_local_report(self):
        from incidentpack.integrations.azure import AzureError

        client = mock.Mock()
        client.get_vm_context.side_effect = AzureError("ARM denied")
        env = {"AZURE_ACCESS_TOKEN": "temporary-arm-token"}
        with tempfile.TemporaryDirectory() as tmpdir, mock.patch.dict(os.environ, env, clear=False):
            result = run_incident_pack(
                IncidentPackRequest(
                    target="20.30.40.50",
                    ports=[22],
                    mock=True,
                    non_interactive=True,
                    out_dir=tmpdir,
                    azure_vm_resource_id=(
                        "/subscriptions/00000000-0000-0000-0000-000000000000/"
                        "resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1"
                    ),
                ),
                azure_client_factory=lambda settings: client,
            )
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(result.evidence["integrations"]["azure"]["status"], "failed")
        self.assertIn("ARM denied", result.evidence["integrations"]["azure"]["error"])

    def test_config_cannot_bypass_runtime_worker_limit(self):
        import yaml

        from incidentpack.validation import MAX_WORKERS

        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = os.path.join(tmpdir, "inventory.yaml")
            with open(config_path, "w", encoding="utf-8") as handle:
                yaml.safe_dump(
                    {
                        "version": 1,
                        "defaults": {"max_workers": MAX_WORKERS + 1},
                    },
                    handle,
                )
            with self.assertRaisesRegex(ValueError, "--workers cannot exceed"):
                run_incident_pack(
                    IncidentPackRequest(
                        target="10.20.30.40",
                        ports=[443],
                        config_path=config_path,
                        mock=True,
                        non_interactive=True,
                        out_dir=tmpdir,
                    )
                )

    def test_nonbaseline_mock_scenario_requires_mock_mode(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaisesRegex(ValueError, "requires --mock"):
                run_incident_pack(
                    IncidentPackRequest(
                        target="10.20.30.40",
                        ports=[443],
                        mock=False,
                        mock_scenario="unreachable",
                        non_interactive=True,
                        out_dir=tmpdir,
                    )
                )

    def test_mock_scenario_flows_through_application_service(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            result = run_incident_pack(
                IncidentPackRequest(
                    target="10.20.30.40",
                    ports=[443],
                    mock=True,
                    mock_scenario="unreachable",
                    non_interactive=True,
                    out_dir=tmpdir,
                )
            )
        self.assertEqual(result.evidence["meta"]["scenario"], "unreachable")
        self.assertEqual(result.evidence["health"]["status"], "failed")

    def test_baseline_keeps_legacy_injected_mock_builder_signature(self):
        calls = []

        def legacy_mock_builder(target, dns_name, ports, inventory=None, *, timeout, tcp_timeout, tcp_attempts, max_workers):
            calls.append(target)
            from incidentpack.evidence import mock_evidence
            return mock_evidence(
                target,
                dns_name,
                ports,
                inventory=inventory,
                timeout=timeout,
                tcp_timeout=tcp_timeout,
                tcp_attempts=tcp_attempts,
                max_workers=max_workers,
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            result = run_incident_pack(
                IncidentPackRequest(
                    target="10.20.30.40",
                    ports=[443],
                    mock=True,
                    non_interactive=True,
                    out_dir=tmpdir,
                ),
                mock_builder=legacy_mock_builder,
            )
        self.assertEqual(calls, ["10.20.30.40"])
        self.assertEqual(result.evidence["meta"]["scenario"], "baseline")


if __name__ == "__main__":
    unittest.main()
