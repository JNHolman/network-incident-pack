"""One explicit inventory selection, one bounded pool, one session per device."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from uuid import uuid4

from incidentpack import __version__
from incidentpack.collectors import iosxe
from incidentpack.config import load_config, positive_int_from_config
from incidentpack.evidence import DEFAULT_MAX_WORKERS
from incidentpack.integrations.netbox import NetBoxClient, NetBoxError, NetBoxSettings
from incidentpack.inventory import resolve_device
from incidentpack.reporting.snapshot import (
    coverage,
    topology_status,
    validate_evidence,
    validate_snapshot,
    validate_targets,
)
from incidentpack.validation import validate_iosxe_timeouts, validate_workers


def now():
    return datetime.now(timezone.utc).isoformat()


def selection(path, workers):
    config = load_config(path)
    section = config.get("snapshot")
    names = section.get("devices") if isinstance(section, dict) else None
    if not isinstance(names, list) or not names or not all(isinstance(n, str) for n in names):
        raise ValueError("snapshot.devices must list inventory names")
    targets = []
    for name in names:
        resolved = resolve_device(config, name)
        targets.append(
            {
                "name": resolved.device,
                "address": resolved.address,
                "netbox_id": config["devices"][resolved.device].get("netbox_id"),
            }
        )
    validate_targets(targets)
    if workers is None:
        workers = positive_int_from_config(config, "max_workers", DEFAULT_MAX_WORKERS)
    validate_workers(workers)
    return targets, workers


def snapshot(devices, topology, started, mode):
    result = {
        "snapshot_schema_version": 1,
        "application_version": __version__,
        "capture_id": str(uuid4()),
        "mode": mode,
        "started_at": started,
        "finished_at": now(),
        "coverage": coverage(devices),
        "devices": devices,
        "topology": topology,
    }
    validate_snapshot(result)
    return result


def collect(path, *, workers, timeout, budget, netbox, mock):
    if type(mock) is not bool or type(netbox) is not bool:
        raise ValueError("Explicit collection mode required")
    validate_iosxe_timeouts(timeout, budget)
    targets, workers = selection(path, workers)
    started = now()

    def capture(target):
        begin = now()
        if mock:
            evidence = iosxe.empty_iosxe_report(status="skipped", error_type="mock_mode")
        else:
            try:
                evidence = iosxe.collect_iosxe(
                    target["address"], mock=False, command_timeout=timeout, budget=budget
                )
                validate_evidence(evidence)
            except Exception:
                # Never let a driver exception or an invalid extension escape into an artifact.
                evidence = iosxe.empty_iosxe_report(status="failed", error_type="collector_error")
        return {**target, "started_at": begin, "finished_at": now(), "evidence": evidence}

    with ThreadPoolExecutor(max_workers=min(workers, len(targets))) as pool:
        devices = list(pool.map(capture, targets))
    topology = {
        "status": "skipped" if mock else "disabled",
        "devices": {},
        "links": [],
        "started_at": None,
        "finished_at": None,
    }
    if netbox and not mock:
        topology["started_at"] = now()
        ids = {d["name"]: d["netbox_id"] for d in targets}
        try:
            client = NetBoxClient(NetBoxSettings.from_env())
            states, links = client.topology(ids)
        except NetBoxError:
            states, links = dict.fromkeys(ids, "unavailable"), []
        topology.update(
            status=topology_status(states), devices=states, links=links, finished_at=now()
        )
    return snapshot(devices, topology, started, "mock" if mock else "live")


def incomplete(doc):
    return doc["mode"] != "mock" and (
        doc["coverage"]["success"] != len(doc["devices"])
        or doc["topology"]["status"] not in ("complete", "disabled")
    )
