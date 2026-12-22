"""Reusable Incident Pack application service, independent from argparse."""

from __future__ import annotations

import json
import logging
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from incidentpack.collectors import iosxe
from incidentpack.config import (
    command_timeout_from_config,
    load_config,
    positive_float_from_config,
    positive_int_from_config,
)
from incidentpack.evidence import (
    DEFAULT_CMD_TIMEOUT,
    DEFAULT_MAX_WORKERS,
    DEFAULT_TCP_ATTEMPTS,
    DEFAULT_TCP_TIMEOUT,
    ProgressCallback,
    collect_live_evidence,
    mock_evidence,
)
from incidentpack.integrations.azure import AzureClient, AzureError, AzureSettings
from incidentpack.integrations.netbox import NetBoxClient, NetBoxSettings
from incidentpack.integrations.servicenow import (
    ServiceNowClient,
    ServiceNowDeliveryUncertain,
    ServiceNowError,
    ServiceNowSettings,
)
from incidentpack.inventory import (
    InventoryError,
    ResolvedTarget,
    resolve_device,
    resolve_direct_target,
)
from incidentpack.reporting import (
    build_markdown,
    sanitize_report,
    validate_report,
    write_outputs,
)
from incidentpack.scenarios import BASELINE_SCENARIO, validate_mock_scenario
from incidentpack.security import redact_secret_text
from incidentpack.validation import (
    normalize_ports,
    validate_iosxe_timeouts,
    validate_md_max_lines,
    validate_ports,
    validate_tcp_attempts,
    validate_tcp_timeout,
    validate_timeout,
    validate_workers,
)

logger = logging.getLogger(__name__)
DEFAULT_MD_MAX_LINES = 40


class ReportOutputError(OSError):
    """Safe publication failure with the ticket outcome, if requested."""


@dataclass(frozen=True)
class IncidentPackRequest:
    """All runtime inputs required to execute one incident-pack collection."""

    target: Optional[str] = None
    device: Optional[str] = None
    netbox_device: Optional[str] = None
    config_path: Optional[str] = None
    dns_name: Optional[str] = None
    ports: Optional[Sequence[int]] = None
    timeout: Optional[int] = None
    non_interactive: bool = False
    mock: bool = False
    mock_scenario: str = BASELINE_SCENARIO
    out_dir: str = "."
    md_max_lines: int = DEFAULT_MD_MAX_LINES
    workers: Optional[int] = None
    tcp_timeout: Optional[float] = None
    tcp_attempts: Optional[int] = None
    servicenow_update: Optional[str] = None
    azure_vm_resource_id: Optional[str] = None
    iosxe: bool = False
    iosxe_timeout: Optional[int] = None
    iosxe_budget: Optional[int] = None


@dataclass(frozen=True)
class IncidentPackResult:
    """Result returned to CLI callers or other Python automation."""

    evidence: Dict[str, Any]
    output_paths: Dict[str, str]
    exit_code: int


@dataclass(frozen=True)
class RuntimePlan:
    """Resolved target plus effective collection policy after precedence rules."""

    target: ResolvedTarget
    ports: List[int]
    timeout: int
    workers: int
    tcp_timeout: float
    tcp_attempts: int
    inventory: Dict[str, str]


def _resolve_runtime_plan(
    request: IncidentPackRequest,
    *,
    netbox_client_factory: Callable[[NetBoxSettings], NetBoxClient],
) -> RuntimePlan:
    config = load_config(request.config_path) if request.config_path else {}
    if request.device and not request.config_path:
        raise InventoryError("--device requires --config.")

    inventory_source = ""
    if request.netbox_device:
        netbox_client = netbox_client_factory(NetBoxSettings.from_env())
        netbox_device = netbox_client.get_device(request.netbox_device)
        direct = resolve_direct_target(
            netbox_device.address,
            config=config if request.config_path else None,
            cli_dns_name=(
                request.dns_name if request.dns_name is not None else netbox_device.dns_name
            ),
            cli_ports=request.ports,
        )
        resolved = ResolvedTarget(
            address=direct.address,
            dns_name=direct.dns_name,
            ports=direct.ports,
            device=netbox_device.name,
            site=netbox_device.site,
            role=netbox_device.role,
        )
        inventory_source = "netbox"
    elif request.device:
        resolved = resolve_device(
            config,
            request.device,
            cli_dns_name=request.dns_name,
            cli_ports=request.ports,
        )
        inventory_source = Path(request.config_path).name if request.config_path else ""
    else:
        resolved = resolve_direct_target(
            request.target or "",
            config=config if request.config_path else None,
            cli_dns_name=request.dns_name,
            cli_ports=request.ports,
        )

    ports = normalize_ports(resolved.ports)
    validate_ports(ports)
    timeout = (
        request.timeout
        if request.timeout is not None
        else command_timeout_from_config(config, DEFAULT_CMD_TIMEOUT)
    )
    workers = (
        request.workers
        if request.workers is not None
        else positive_int_from_config(config, "max_workers", DEFAULT_MAX_WORKERS)
    )
    tcp_attempts = (
        request.tcp_attempts
        if request.tcp_attempts is not None
        else positive_int_from_config(config, "tcp_attempts", DEFAULT_TCP_ATTEMPTS)
    )
    tcp_timeout = (
        request.tcp_timeout
        if request.tcp_timeout is not None
        else positive_float_from_config(config, "tcp_timeout", DEFAULT_TCP_TIMEOUT)
    )

    validate_timeout(timeout)
    validate_workers(workers)
    validate_tcp_attempts(tcp_attempts)
    validate_tcp_timeout(tcp_timeout)
    validate_md_max_lines(request.md_max_lines)

    inventory = resolved.metadata(inventory_source) if resolved.device or inventory_source else {}
    return RuntimePlan(
        target=resolved,
        ports=ports,
        timeout=timeout,
        workers=workers,
        tcp_timeout=tcp_timeout,
        tcp_attempts=tcp_attempts,
        inventory=inventory,
    )


def _collection_options(request: IncidentPackRequest):
    scenario = validate_mock_scenario(request.mock_scenario)
    if not request.mock and scenario != BASELINE_SCENARIO:
        raise ValueError("--mock-scenario requires --mock.")
    if type(request.iosxe) is not bool or (request.iosxe and type(request.mock) is not bool):
        raise ValueError("IOS-XE and mock mode require explicit boolean values.")
    if not request.iosxe and (
        request.iosxe_timeout is not None or request.iosxe_budget is not None
    ):
        raise ValueError("--iosxe-timeout and --iosxe-budget require --iosxe.")
    command_timeout = (
        request.iosxe_timeout
        if request.iosxe_timeout is not None
        else iosxe.DEFAULT_COMMAND_TIMEOUT
    )
    budget = request.iosxe_budget if request.iosxe_budget is not None else iosxe.DEFAULT_BUDGET
    if request.iosxe:
        validate_iosxe_timeouts(command_timeout, budget)
    return scenario, command_timeout, budget


def _validated_report(evidence):
    safe = sanitize_report(evidence)
    validate_report(safe)
    return safe


def _update_incident(request, evidence, client_factory):
    # Markdown may omit or truncate fields. Check the full report and the exact
    # note before appending, without letting JSON escapes hide invalid Unicode.
    try:
        json.dumps(evidence, ensure_ascii=False, allow_nan=False).encode("utf-8")
        notes = build_markdown(evidence, md_max_lines=request.md_max_lines)
        notes.encode("utf-8")
        Path(request.out_dir).mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryFile(dir=request.out_dir):
            pass
    except Exception:
        raise ReportOutputError(
            "Report preparation failed. ServiceNow update was not attempted."
        ) from None
    try:
        client = client_factory(ServiceNowSettings.from_env())
        incident = client.add_work_notes(request.servicenow_update, notes)
        delivery_status = "updated"
        evidence.setdefault("integrations", {})["servicenow"] = {
            "status": delivery_status,
            "incident": incident.number,
        }
        logger.info("Updated ServiceNow incident=%s", incident.number)
    except ServiceNowError as error:
        delivery_status = (
            "uncertain" if isinstance(error, ServiceNowDeliveryUncertain) else "failed"
        )
        evidence.setdefault("integrations", {})["servicenow"] = {
            "status": delivery_status,
            "incident": request.servicenow_update.strip().upper(),
            "error": str(error),
        }
        logger.error(
            "ServiceNow update %s: %s", delivery_status, redact_secret_text(str(error))
        )
    return delivery_status


def _publish_report(request, evidence, progress_callback, delivery_status):
    # The outcome must survive failure of the report that would normally record it.
    output_paths = None
    try:
        if request.azure_vm_resource_id or request.servicenow_update:
            evidence = _validated_report(evidence)
        if progress_callback is not None:
            progress_callback("report_started", {})
        output_paths = write_outputs(
            evidence,
            out_dir=request.out_dir,
            md_max_lines=request.md_max_lines,
        )
        if progress_callback is not None:
            progress_callback("report_completed", {"output_paths": output_paths})
    except Exception as error:
        if delivery_status is None and (output_paths is not None or not isinstance(error, OSError)):
            raise
        message = (
            "Reports written. Completion callback failed."
            if output_paths is not None
            else "Report generation or publication failed."
        )
        if delivery_status is not None:
            message += f" ServiceNow update {delivery_status}."
            if delivery_status in ("updated", "uncertain"):
                message += " Check the incident before retrying."
        raise ReportOutputError(message) from None
    return evidence, output_paths


def run_incident_pack(
    request: IncidentPackRequest,
    *,
    netbox_client_factory: Optional[Callable[[NetBoxSettings], NetBoxClient]] = None,
    servicenow_client_factory: Optional[Callable[[ServiceNowSettings], ServiceNowClient]] = None,
    azure_client_factory: Optional[Callable[[AzureSettings], AzureClient]] = None,
    mock_builder: Callable[..., Dict[str, Any]] = mock_evidence,
    live_collector: Callable[..., Dict[str, Any]] = collect_live_evidence,
    iosxe_collector: Optional[Callable[..., Dict[str, Any]]] = None,
    progress_callback: Optional[ProgressCallback] = None,
) -> IncidentPackResult:
    """Execute one complete incident-pack workflow and return a reusable result object."""
    resolved_netbox_factory = netbox_client_factory or NetBoxClient
    resolved_servicenow_factory = servicenow_client_factory or ServiceNowClient
    resolved_azure_factory = azure_client_factory or AzureClient
    scenario, command_timeout, budget = _collection_options(request)
    plan = _resolve_runtime_plan(request, netbox_client_factory=resolved_netbox_factory)
    resolved = plan.target
    logger.info(
        "Starting incident pack target=%s device=%s site=%s mode=%s ports=%s workers=%s",
        resolved.address,
        resolved.device or "direct",
        resolved.site or "",
        "mock" if request.mock else "live",
        plan.ports,
        plan.workers,
    )

    def collect_device() -> Dict[str, Any]:
        if progress_callback is not None:
            progress_callback("iosxe_started", {})
        try:
            collector = iosxe.collect_iosxe if iosxe_collector is None else iosxe_collector
            return collector(
                resolved.address, mock=False, command_timeout=command_timeout, budget=budget
            )
        except Exception:
            # Driver or injected collector exceptions may contain session transcripts.
            return iosxe.empty_iosxe_report(status="failed", error_type="collector_error")

    common = {
        "target": resolved.address,
        "dns_name": resolved.dns_name,
        "ports": plan.ports,
        "inventory": plan.inventory,
        "timeout": plan.timeout,
        "tcp_timeout": plan.tcp_timeout,
        "tcp_attempts": plan.tcp_attempts,
        "max_workers": plan.workers,
    }
    if request.mock:
        if scenario == BASELINE_SCENARIO:
            # Preserve compatibility with injected mock builders that predate named scenarios.
            evidence = mock_builder(**common)
        else:
            evidence = mock_builder(**common, scenario=scenario)
        if request.iosxe:
            evidence["device_evidence"] = iosxe.empty_iosxe_report(
                status="skipped", error_type="mock_mode"
            )
    else:
        live_kwargs: Dict[str, Any] = {
            "non_interactive": request.non_interactive,
            **common,
        }
        if progress_callback is not None:
            live_kwargs["progress_callback"] = progress_callback
        if request.iosxe and live_collector is collect_live_evidence and plan.workers > 1:
            # One shared pool. The SSH task never submits or waits on host work.
            with ThreadPoolExecutor(
                max_workers=plan.workers, thread_name_prefix="incident"
            ) as pool:
                device = pool.submit(collect_device)
                evidence = live_collector(**live_kwargs, executor=pool)
                evidence["device_evidence"] = device.result()
        else:
            # Preserve the original call signature for injected host collectors.
            evidence = live_collector(**live_kwargs)
            if request.iosxe:
                evidence["device_evidence"] = collect_device()

    # Redact recognizable credential content before validation or any external handoff.
    evidence = _validated_report(evidence)

    exit_code = 0
    if request.iosxe:
        status = evidence["device_evidence"]["status"]
        if progress_callback is not None:
            event = "iosxe_skipped" if request.mock else "iosxe_completed"
            progress_callback(event, {"status": status})
        if status in ("partial", "failed"):
            exit_code = 1
    if request.azure_vm_resource_id:
        try:
            azure = resolved_azure_factory(AzureSettings.from_env())
            context = azure.get_vm_context(request.azure_vm_resource_id)
            evidence["cloud"] = context.to_report()
            evidence.setdefault("integrations", {})["azure"] = {
                "status": "enriched",
                "resource": context.name,
            }
            logger.info("Enriched report from Azure VM=%s", redact_secret_text(context.name))
        except AzureError as error:
            evidence.setdefault("integrations", {})["azure"] = {
                "status": "failed",
                "error": str(error),
            }
            logger.error("Azure enrichment failed: %s", redact_secret_text(str(error)))
            exit_code = 1

    delivery_status = None
    if request.servicenow_update:
        # Azure context and diagnostics arrived after the initial validation.
        if request.azure_vm_resource_id:
            evidence = _validated_report(evidence)
        delivery_status = _update_incident(request, evidence, resolved_servicenow_factory)
        if delivery_status != "updated":
            exit_code = 1

    evidence, output_paths = _publish_report(request, evidence, progress_callback, delivery_status)
    logger.info(
        "Incident pack complete json=%s markdown=%s",
        output_paths["json"],
        output_paths["md"],
    )
    return IncidentPackResult(
        evidence=evidence,
        output_paths=output_paths,
        exit_code=exit_code,
    )
