"""Versioned report contract and deterministic collection-completeness summary."""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping, Sequence
from ipaddress import IPv4Address, IPv4Network
from typing import Any, List, TypedDict

from incidentpack.collectors.iosxe import COMMANDS, MAX_ROWS
from incidentpack.security import redact_secret_text

CURRENT_SCHEMA_VERSION = 2
_ALLOWED_HEALTH = {"healthy", "degraded", "failed", "unknown"}
_FORBIDDEN_SECRET_KEYS = {
    "password",
    "passwd",
    "token",
    "secret",
    "authorization",
    "api_key",
    "apikey",
}
_PARSE_SECTIONS = ("interfaces", "routes", "neighbors", "ping", "traceroute")


def sanitize_report(value: Any) -> Any:
    """Return a deep report copy with credential-like string content redacted."""
    if isinstance(value, Mapping):
        return {key: sanitize_report(child) for key, child in value.items()}
    if isinstance(value, list):
        return [sanitize_report(child) for child in value]
    if isinstance(value, tuple):
        return [sanitize_report(child) for child in value]
    if isinstance(value, str):
        return redact_secret_text(value)
    return copy.deepcopy(value)


class ReportValidationError(ValueError):
    """Raised when an evidence object violates the report contract."""


class CollectionSummary(TypedDict):
    commands_total: int
    commands_succeeded: int
    commands_failed: int
    commands_timed_out: int
    tcp_total: int
    tcp_succeeded: int
    tcp_failed: int
    parser_errors: int


def build_collection_summary(evidence: Mapping[str, Any]) -> CollectionSummary:
    """Return deterministic counts describing collection completeness, not health."""
    commands = list(evidence.get("commands") or [])
    tcp = list(evidence.get("tcp") or [])

    parser_errors = 0
    for section_name in _PARSE_SECTIONS:
        section = evidence.get(section_name) or {}
        if isinstance(section, Mapping) and section.get("parse_error"):
            parser_errors += 1

    succeeded_commands = sum(
        1 for command in commands if isinstance(command, Mapping) and command.get("ok") is True
    )
    timed_out_commands = sum(
        1
        for command in commands
        if isinstance(command, Mapping) and command.get("timed_out") is True
    )
    tcp_succeeded = sum(
        1 for result in tcp if isinstance(result, Mapping) and result.get("ok") is True
    )

    return {
        "commands_total": len(commands),
        "commands_succeeded": succeeded_commands,
        "commands_failed": len(commands) - succeeded_commands,
        "commands_timed_out": timed_out_commands,
        "tcp_total": len(tcp),
        "tcp_succeeded": tcp_succeeded,
        "tcp_failed": len(tcp) - tcp_succeeded,
        "parser_errors": parser_errors,
    }


def _require_mapping(container: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = container.get(key)
    if not isinstance(value, Mapping):
        raise ReportValidationError(f"Report field '{key}' must be an object.")
    return value


def _require_list(container: Mapping[str, Any], key: str) -> List[Any]:
    value = container.get(key)
    if not isinstance(value, list):
        raise ReportValidationError(f"Report field '{key}' must be a list.")
    return value


def _find_forbidden_key(value: Any, path: str = "report") -> str:
    if isinstance(value, Mapping):
        for key, child in value.items():
            key_text = str(key)
            if key_text.lower() in _FORBIDDEN_SECRET_KEYS:
                return f"{path}.{key_text}"
            found = _find_forbidden_key(child, f"{path}.{key_text}")
            if found:
                return found
    elif isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        for index, child in enumerate(value):
            found = _find_forbidden_key(child, f"{path}[{index}]")
            if found:
                return found
    return ""


_DEVICE_ERRORS = {
    "invalid_credentials",
    "invalid_key_file",
    "invalid_known_hosts",
    "dependency_missing",
    "budget_exhausted",
    "command_timeout",
    "output_limit",
    "unexpected_command",
    "authentication_failed",
    "host_key_rejected",
    "connection_failed",
    "connection_timeout",
    "connection_lost",
    "session_error",
    "collector_error",
    "empty_output",
    "truncated",
    "authorization_denied",
    "unsupported_command",
    "command_error",
    "parse_error",
    "mock_mode",
}


def _count(value: Any) -> bool:
    return type(value) is int and value >= 0


def _valid_device_item(section: str, item: Mapping[str, Any]) -> bool:
    def text(key: str) -> bool:
        value = item[key]
        return isinstance(value, str) and 0 < len(value) <= 128 and value.isprintable()

    if section == "interfaces":
        return (
            text("name")
            and item["admin_state"] in ("up", "down")
            and item["oper_state"] in ("up", "down", "reset", "deleted")
            and item["line_protocol"] in ("up", "down", "lowerlayerdown", "unknown")
            and all(item[k] is None or text(k) for k in ("speed", "duplex"))
            and all(
                item[k] is None or _count(item[k])
                for k in ("input_errors", "output_errors", "crc_errors", "output_drops")
            )
        )
    if section == "routes":
        return (
            text("prefix")
            and str(IPv4Network(item["prefix"])) == item["prefix"]
            and text("protocol")
            and (
                item["next_hop"] is None
                or (text("next_hop") and str(IPv4Address(item["next_hop"])) == item["next_hop"])
            )
            and (item["interface"] is None or text("interface"))
            and (item["next_hop"] is not None or item["interface"] is not None)
            and all(item[k] is None or _count(item[k]) for k in ("distance", "metric"))
        )
    return (
        text("neighbor")
        and str(IPv4Address(item["neighbor"])) == item["neighbor"]
        and _count(item["remote_as"])
        and item["remote_as"] <= 4294967295
        and text("uptime")
        and item["state"]
        in (
            "established",
            "idle",
            "idle (admin)",
            "idle (pfxct)",
            "active",
            "connect",
            "opensent",
            "openconfirm",
        )
        and (
            item["prefixes_received"] is None
            or (item["state"] == "established" and _count(item["prefixes_received"]))
        )
    )


def _validate_device(device: Mapping[str, Any], *, mock: bool) -> None:
    """Validate the optional IOS-XE extension without changing host schema v2."""

    def check(condition: bool) -> None:
        if not condition:
            raise ReportValidationError("Invalid IOS-XE device evidence.")

    def check_result(result: Mapping[str, Any]) -> None:
        check(_count(result["duration_ms"]))
        error = result["error_type"]
        check(error is None or (isinstance(error, str) and error in _DEVICE_ERRORS))

    try:
        check(device["platform"] == "cisco_iosxe" and device["transport"] == "ssh")
        check_result(device)
        overall = device["status"]
        completed = 0
        failed = 0
        for key, command in COMMANDS:
            section = _require_mapping(device, key)
            check_result(section)
            check(section["command"] == command)
            status = section["status"]
            check(
                status in ("success", "failed", "skipped")
                or (key == "bgp" and status == "not_configured")
            )
            check(section["error_type"] != "mock_mode")
            check((status == "failed") == (section["error_type"] is not None))
            items = _require_list(section, "items")
            check(len(items) <= MAX_ROWS and (not items or status == "success"))
            check(all(isinstance(row, Mapping) and _valid_device_item(key, row) for row in items))
            completed += status in ("success", "not_configured")
            failed += status == "failed"
    except (KeyError, TypeError, ValueError):
        raise ReportValidationError("Invalid IOS-XE device evidence.") from None

    if mock:
        check(overall == "skipped" and device["error_type"] == "mock_mode")
        check(not completed and not failed)
    else:
        check(device["error_type"] != "mock_mode")
        if completed == len(COMMANDS) and device["error_type"] is None:
            check(overall == "success")
        else:
            check(failed > 0 or device["error_type"] is not None)
            check(overall == ("partial" if completed else "failed"))


def validate_report(evidence: Mapping[str, Any]) -> None:
    """Validate the JSON/Markdown handoff contract before it leaves the process."""
    if not isinstance(evidence, Mapping):
        raise ReportValidationError("Report must be an object.")

    version = evidence.get("schema_version")
    if version != CURRENT_SCHEMA_VERSION:
        raise ReportValidationError(
            f"Unsupported report schema_version {version!r}; expected {CURRENT_SCHEMA_VERSION}."
        )

    meta = _require_mapping(evidence, "meta")
    for key in ("timestamp_utc", "host", "os", "target", "ports", "mode"):
        if key not in meta:
            raise ReportValidationError(f"Report metadata is missing required field '{key}'.")
    if not isinstance(meta.get("ports"), list):
        raise ReportValidationError("Report metadata field 'ports' must be a list.")
    if not str(meta.get("target") or "").strip():
        raise ReportValidationError("Report metadata field 'target' cannot be empty.")

    _require_mapping(evidence, "collection")
    _require_mapping(evidence, "context")
    commands = _require_list(evidence, "commands")
    tcp = _require_list(evidence, "tcp")
    health = _require_mapping(evidence, "health")
    summary = _require_mapping(evidence, "collection_summary")

    if "device_evidence" in evidence:
        if meta["mode"] not in ("live", "mock"):
            raise ReportValidationError("IOS-XE evidence requires a live or mock report.")
        _validate_device(_require_mapping(evidence, "device_evidence"), mock=meta["mode"] == "mock")

    health_status = str(health.get("status") or "")
    reachability = str(health.get("reachability") or "")
    if health_status not in _ALLOWED_HEALTH:
        raise ReportValidationError(f"Invalid overall health status '{health_status}'.")
    if reachability not in _ALLOWED_HEALTH:
        raise ReportValidationError(f"Invalid reachability status '{reachability}'.")

    expected_summary = build_collection_summary(evidence)
    for key, expected in expected_summary.items():
        actual = summary.get(key)
        if actual != expected:
            raise ReportValidationError(
                f"Collection summary field '{key}' is inconsistent: {actual!r} != {expected!r}."
            )

    for index, command in enumerate(commands):
        if not isinstance(command, Mapping):
            raise ReportValidationError(f"Command result {index} must be an object.")
        for key in (
            "cmd",
            "rc",
            "ok",
            "stdout",
            "stderr",
            "error_type",
            "timed_out",
            "duration_ms",
        ):
            if key not in command:
                raise ReportValidationError(
                    f"Command result {index} is missing required field '{key}'."
                )

    for index, result in enumerate(tcp):
        if not isinstance(result, Mapping):
            raise ReportValidationError(f"TCP result {index} must be an object.")
        for key in ("host", "port", "ok", "error", "error_type", "attempts", "duration_ms"):
            if key not in result:
                raise ReportValidationError(
                    f"TCP result {index} is missing required field '{key}'."
                )

    forbidden_path = _find_forbidden_key(evidence)
    if forbidden_path:
        raise ReportValidationError(
            f"Report contains forbidden secret-bearing field '{forbidden_path}'."
        )

    try:
        json.dumps(evidence)
    except (TypeError, ValueError) as error:
        raise ReportValidationError(f"Report is not JSON serializable: {error}") from error
