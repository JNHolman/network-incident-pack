"""Optional IOS-XE collection for one explicitly selected, authorized device.

Install the cisco extra for live use. Set IOSXE_USERNAME and either IOSXE_PASSWORD
or IOSXE_KEY_FILE (optionally IOSXE_KEY_PASSPHRASE). Trust only preverified keys
in IOSXE_KNOWN_HOSTS or the user's known_hosts file. Use a read-only account.
Only normalized records and fixed diagnostic codes may leave the collector.
"""

from __future__ import annotations

import logging
import os
import re
import threading
from contextlib import contextmanager
from pathlib import Path
from time import monotonic
from typing import Any, Iterator

from incidentpack.parsers.iosxe import parse_bgp, parse_interfaces, parse_routes
from incidentpack.validation import validate_host, validate_iosxe_timeouts

_COMMANDS = (
    ("interfaces", "show interfaces", parse_interfaces),
    ("routes", "show ip route", parse_routes),
    ("bgp", "show ip bgp summary", parse_bgp),
)
# IOS driver setup changes only this terminal's display. No configuration or enable.
_ALLOWED_WRITES = {"", "terminal width 511", "terminal length 0", *(cmd for _, cmd, _ in _COMMANDS)}
_MAX_BYTES = 2 * 1024 * 1024
DEFAULT_COMMAND_TIMEOUT = 15
DEFAULT_BUDGET = 60
MAX_ROWS = 10000
COMMANDS = tuple((name, command) for name, command, _ in _COMMANDS)

# Keep one filter installed until the last session closes. Removing per-session
# filters during another thread's logging dispatch can skip its transcript guard.
_session_lock = threading.Lock()
_session_workers = set()


def _allow_unrelated_logs(_record):
    return threading.get_ident() not in _session_workers


class _CollectionError(Exception):
    """Only fixed, report-safe codes cross the transport boundary."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _credentials() -> dict[str, Any]:
    username = os.getenv("IOSXE_USERNAME", "").strip()
    password = os.getenv("IOSXE_PASSWORD") or None
    key = os.getenv("IOSXE_KEY_FILE") or None
    passphrase = os.getenv("IOSXE_KEY_PASSPHRASE") or None
    known_hosts = os.getenv("IOSXE_KNOWN_HOSTS") or None
    if not username or bool(password) == bool(key) or (passphrase and not key):
        raise _CollectionError("invalid_credentials")
    if key and not Path(key).is_file():
        raise _CollectionError("invalid_key_file")
    if known_hosts and not Path(known_hosts).is_file():
        raise _CollectionError("invalid_known_hosts")
    return {
        "username": username,
        "password": password,
        "key_file": key,
        "passphrase": passphrase,
        # Paramiko receives the explicit key filename independently of key discovery.
        "use_keys": False,
        "allow_agent": False,
        "ssh_strict": True,
        "system_host_keys": not known_hosts,
        "alt_host_keys": bool(known_hosts),
        "alt_key_file": known_hosts or "",
    }


@contextmanager
def _session(host: str, deadline: float) -> Iterator[Any]:
    """Keep optional imports, channel limits and driver errors inside the live path."""
    try:
        from netmiko.channel import SSHChannel
        from netmiko.cisco.cisco_ios import CiscoIosSSH
        from netmiko.exceptions import (
            NetmikoAuthenticationException,
            NetmikoTimeoutException,
            ReadTimeout,
        )
        from paramiko import BadHostKeyException
    except ImportError:
        raise _CollectionError("dependency_missing") from None

    class LimitedChannel(SSHChannel):
        # Netmiko normally drains all ready buffers before checking read_timeout.
        remaining = _MAX_BYTES
        expires = deadline

        def read_buffer(self):
            if monotonic() >= self.expires:
                if self.expires == deadline:
                    raise _CollectionError("budget_exhausted")
                raise _CollectionError("command_timeout")
            chunk = super().read_buffer()
            self.remaining -= len(chunk.encode("utf-8"))
            if self.remaining < 0:
                raise _CollectionError("output_limit")
            return chunk

    class ReadOnlyIOS(CiscoIosSSH):
        def write_channel(self, out_data):
            if out_data.strip() not in _ALLOWED_WRITES:
                raise _CollectionError("unexpected_command")
            return super().write_channel(out_data)

        def cleanup(self, *args, **kwargs):
            # Close SSH directly. Never probe or exit configuration mode.
            pass

        def find_prompt(self, *args, **kwargs):
            # Capture the exact EXEC prompt before the IOS driver shortens the hostname.
            prompt = super().find_prompt(*args, **kwargs)
            self._prompt_pattern = rf"(?:^|\n){re.escape(prompt)}[ \t]*\Z"
            return prompt

        def send_command(self, command_string, *, read_timeout):
            self.channel.remaining = _MAX_BYTES
            self.channel.expires = min(deadline, monotonic() + read_timeout)
            return super().send_command(
                command_string, read_timeout=read_timeout, expect_string=self._prompt_pattern
            )

    options = _credentials()
    # Netmiko emits raw channel contents at DEBUG. Filter only this worker's records.
    logger = logging.getLogger("netmiko")
    worker = threading.get_ident()

    with _session_lock:
        if not _session_workers:
            logger.addFilter(_allow_unrelated_logs)
        _session_workers.add(worker)
    session = None
    try:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise _CollectionError("budget_exhausted")
        session = ReadOnlyIOS(
            host=host,
            device_type="cisco_ios",
            port=22,
            auto_connect=False,
            conn_timeout=min(5, remaining),
            banner_timeout=min(10, remaining),
            auth_timeout=min(10, remaining),
            blocking_timeout=min(5, remaining),
            session_log=None,
            **options,
        )
        session.establish_connection()
        if monotonic() >= deadline:
            raise _CollectionError("budget_exhausted")
        session.channel = LimitedChannel(session.remote_conn, session.encoding)
        session.session_preparation()
        yield session
    except NetmikoAuthenticationException:
        raise _CollectionError("authentication_failed") from None
    except NetmikoTimeoutException as exc:
        # Netmiko wraps Paramiko host-key rejection in a connection timeout.
        if isinstance(exc.__context__, BadHostKeyException) or "not found in known_hosts" in str(
            exc
        ):
            raise _CollectionError("host_key_rejected") from None
        raise _CollectionError("connection_failed") from None
    except BadHostKeyException:
        raise _CollectionError("host_key_rejected") from None
    except ReadTimeout:
        raise _CollectionError("command_timeout") from None
    finally:
        try:
            if session is not None:
                session.disconnect()
        finally:
            with _session_lock:
                _session_workers.remove(worker)
                if not _session_workers:
                    logger.removeFilter(_allow_unrelated_logs)


def _parse_section(name, parser, output):
    if not isinstance(output, str) or not output.strip():
        return "failed", "empty_output", []
    if len(output.encode("utf-8")) > _MAX_BYTES:
        return "failed", "output_limit", []
    if "--More--" in output:
        return "failed", "truncated", []
    for line in output.splitlines():
        if len(line) > 4096:
            return "failed", "output_limit", []
        if not line.lstrip().startswith("%"):
            continue
        diagnostic = line.strip("% ").lower()
        if name == "bgp" and diagnostic.startswith(("bgp not active", "bgp not configured")):
            return "not_configured", None, []
        if "authorization" in diagnostic or "permission denied" in diagnostic:
            return "failed", "authorization_denied", []
        if diagnostic.startswith(("invalid input", "unknown command", "unrecognized command")):
            return "failed", "unsupported_command", []
        return "failed", "command_error", []
    try:
        items = parser(output)
    except ValueError:
        return "failed", "parse_error", []
    if len(items) > MAX_ROWS:
        return "failed", "output_limit", []
    return "success", None, items


def empty_iosxe_report(*, status: str, error_type: str) -> dict[str, Any]:
    """Build a report when no command could run, without loading SSH dependencies."""
    report: dict[str, Any] = {"platform": "cisco_iosxe", "transport": "ssh"}
    for name, command, _ in _COMMANDS:
        report[name] = {
            "command": command,
            "status": "skipped",
            "error_type": None,
            "duration_ms": 0,
            "items": [],
        }
    return {**report, "status": status, "error_type": error_type, "duration_ms": 0}


def collect_iosxe(
    host: str,
    *,
    mock: bool,
    command_timeout: int = DEFAULT_COMMAND_TIMEOUT,
    budget: int = DEFAULT_BUDGET,
) -> dict[str, Any]:
    """Collect normalized evidence only. One session, no retries, no raw output."""
    started = monotonic()
    report = empty_iosxe_report(status="skipped", error_type="mock_mode")
    if mock is not False:
        return report

    host = validate_host(host, "IOS-XE host")
    validate_iosxe_timeouts(command_timeout, budget)

    deadline = started + budget
    active = None
    failure = None
    try:
        with _session(host, deadline) as session:
            for name, command, parser in _COMMANDS:
                before = monotonic()
                remaining = deadline - before
                if remaining <= 0:
                    raise _CollectionError("budget_exhausted")
                active = report[name]
                output = session.send_command(command, read_timeout=min(command_timeout, remaining))
                if monotonic() >= deadline:
                    raise _CollectionError("budget_exhausted")
                status, error, items = _parse_section(name, parser, output)
                active.update(
                    status=status,
                    error_type=error,
                    items=items,
                    duration_ms=round((monotonic() - before) * 1000),
                )
                active = None
                if error in {"output_limit", "truncated"}:
                    break
    except _CollectionError as exc:
        failure = exc.code
    except TimeoutError:
        failure = "command_timeout" if active is not None else "connection_timeout"
    except Exception:
        # Third-party exceptions can contain credentials, prompts and device output.
        failure = "connection_lost" if active is not None else "session_error"

    if active is not None:
        active.update(
            status="failed", error_type=failure, duration_ms=round((monotonic() - before) * 1000)
        )
    completed = sum(
        report[key]["status"] in ("success", "not_configured") for key, _, _ in _COMMANDS
    )
    report["status"] = (
        "success"
        if completed == len(_COMMANDS) and not failure
        else ("partial" if completed else "failed")
    )
    report["error_type"] = failure
    report["duration_ms"] = round((monotonic() - started) * 1000)
    return report
