"""Strict snapshot v1 contract and private, no-replace artifact publication."""

import json
import os
import re
import tempfile
from datetime import datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from uuid import UUID

from incidentpack.collectors.iosxe import COMMANDS
from incidentpack.reporting.schema import validate_device
from incidentpack.security import redact_secret_text
from incidentpack.validation import validate_host

COUNTERS = ("input_errors", "output_errors", "crc_errors", "output_drops")
FIELDS = {
    "interfaces": {
        "name",
        "admin_state",
        "oper_state",
        "line_protocol",
        "speed",
        "duplex",
        *COUNTERS,
    },
    "routes": {"prefix", "protocol", "next_hop", "interface", "distance", "metric"},
    "bgp": {"neighbor", "remote_as", "state", "uptime", "prefixes_received"},
}
OUTCOMES = ("success", "partial", "failed", "skipped")


def check(condition):
    if not condition:
        raise ValueError("Invalid snapshot data")


def fields(record, keys):
    check(isinstance(record, dict) and record.keys() == set(keys))


def utc(value):
    instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
    check(instant.utcoffset() == timedelta(0))
    return instant


def coverage(devices):
    states = [d["evidence"]["status"] for d in devices]
    return {"requested": len(states), **{state: states.count(state) for state in OUTCOMES}}


def validate_targets(devices):
    check(isinstance(devices, list) and devices)
    names, addresses, ids = set(), set(), set()
    for device in devices:
        name, address, number = device["name"], device["address"], device["netbox_id"]
        check(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", name))
        check(validate_host(address) == address)
        try:
            identity = str(ip_address(address))
        except ValueError:
            identity = address.rstrip(".").lower()
        check(name not in names and identity not in addresses)
        if number is not None:
            check(type(number) is int and number > 0 and number not in ids)
            ids.add(number)
        names.add(name)
        addresses.add(identity)


def validate_evidence(evidence, *, skipped=False):
    # The legacy contract permits local extensions. Snapshots must be closed.
    fields(evidence, {"platform", "transport", "status", "duration_ms", "error_type", *FIELDS})
    validate_device(evidence, mock=skipped)
    for key, _ in COMMANDS:
        section = evidence[key]
        fields(section, {"command", "status", "error_type", "duration_ms", "items"})
        rows = section["items"]
        for item in rows:
            fields(item, FIELDS[key])
            for value in item.values():
                if isinstance(value, str):
                    check(redact_secret_text(value) == value)
        if key in ("interfaces", "bgp"):
            field = "name" if key == "interfaces" else "neighbor"
            check(len({row[field] for row in rows}) == len(rows))
        if key == "interfaces" and section["status"] == "success":
            check(rows)


def topology_status(states):
    unique = set(states.values())
    return next(iter(unique)) if len(unique) == 1 else "partial"


def _validate_topology(topology, devices, start, end, mode):
    fields(topology, {"status", "devices", "links", "started_at", "finished_at"})
    status, states, links = topology["status"], topology["devices"], topology["links"]
    check(isinstance(links, list) and isinstance(states, dict))
    if status in ("disabled", "skipped"):
        check(
            not states and not links and topology["started_at"] is topology["finished_at"] is None
        )
        check((mode == "mock") == (status == "skipped"))
        return
    check(
        mode != "mock"
        and start <= utc(topology["started_at"]) <= utc(topology["finished_at"]) <= end
    )
    check(set(states) == {d["name"] for d in devices})
    check(set(states.values()) <= {"complete", "partial", "unmatched", "unavailable"})
    check(status == topology_status(states))
    selected = {d["netbox_id"] for d in devices if states[d["name"]] in ("complete", "partial")}
    check(None not in selected)
    seen = set()
    names = set()
    for pair in links:
        check(isinstance(pair, list) and len(pair) == 2)
        for endpoint in pair:
            fields(endpoint, {"device_id", "interface_id", "name"})
            for field in ("device_id", "interface_id"):
                check(type(endpoint[field]) is int and endpoint[field] > 0)
            name = endpoint["name"]
            check(isinstance(name, str) and 0 < len(name) <= 128 and name.isprintable())
            check(redact_secret_text(name) == name)
            identity = (endpoint["device_id"], name)
            check(identity not in names)
            names.add(identity)
        check(any(side["device_id"] in selected for side in pair))
        key = tuple(side["interface_id"] for side in pair)
        check(key[0] < key[1] and not seen.intersection(key))
        seen.update(key)


def validate_snapshot(doc):
    try:
        fields(
            doc,
            {
                "snapshot_schema_version",
                "application_version",
                "capture_id",
                "mode",
                "started_at",
                "finished_at",
                "devices",
                "coverage",
                "topology",
            },
        )
        check(type(doc["snapshot_schema_version"]) is int and doc["snapshot_schema_version"] == 1)
        check(re.fullmatch(r"\d+\.\d+\.\d+", doc["application_version"]))
        check(str(UUID(doc["capture_id"])) == doc["capture_id"])
        check(doc["mode"] in ("live", "mock", "synthetic"))
        start, end = utc(doc["started_at"]), utc(doc["finished_at"])
        devices = doc["devices"]
        validate_targets(devices)
        for device in devices:
            fields(
                device, {"name", "address", "netbox_id", "started_at", "finished_at", "evidence"}
            )
            check(start <= utc(device["started_at"]) <= utc(device["finished_at"]) <= end)
            validate_evidence(device["evidence"], skipped=doc["mode"] == "mock")
        check(doc["coverage"] == coverage(devices))
        check(all(type(v) is int for v in doc["coverage"].values()))
        _validate_topology(doc["topology"], devices, start, end, doc["mode"])
    except (TypeError, AttributeError, KeyError, ValueError, OverflowError) as exc:
        raise ValueError("Invalid or incompatible snapshot") from exc


def _unique_object(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs))
    return obj


def load_snapshot(path):
    with Path(path).open(encoding="utf-8") as source:
        doc = json.load(source, object_pairs_hook=_unique_object)
    validate_snapshot(doc)
    return doc


def private_directory(path):
    directory = Path(path).expanduser()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = directory.lstat()
    if directory.is_symlink() or (
        os.name == "posix" and (st.st_uid != os.getuid() or st.st_mode & 0o077)
    ):
        raise OSError("Use an owner-only output directory")
    return directory


def publish(path, data):
    """Publish a fully synced, private file. A collision never replaces an existing name."""
    content = data if isinstance(data, str) else json.dumps(data, indent=2, allow_nan=False) + "\n"
    temp = tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False)
    try:
        with temp:
            temp.write(content)
            temp.flush()
            os.fsync(temp.fileno())
        os.link(temp.name, path)
    finally:
        Path(temp.name).unlink(missing_ok=True)
    return path
