"""Compare only equivalent, successfully captured observations."""

from collections import defaultdict
from datetime import timedelta

from incidentpack.reporting.snapshot import COUNTERS, utc, validate_snapshot


def _rows(section, items):
    if section == "routes":
        grouped = defaultdict(list)
        for item in items:
            grouped[item["prefix"]].append({k: v for k, v in item.items() if k != "prefix"})
        for paths in grouped.values():
            paths.sort(
                key=lambda p: (
                    p["protocol"],
                    p["next_hop"] or "",
                    p["interface"] or "",
                    str(p["distance"]),
                    str(p["metric"]),
                )
            )
        return grouped
    if section == "bgp":
        # Uptime advances naturally. It cannot establish a flap between captures.
        return {
            i["neighbor"]: {k: i[k] for k in ("state", "remote_as", "prefixes_received")}
            for i in items
        }
    return {i["name"]: i for i in items}


def _changes(section, left, right):
    old, new = _rows(section, left), _rows(section, right)
    for key in sorted(old.keys() | new.keys()):
        a, b = old.get(key), new.get(key)
        if a == b:
            continue
        if section != "interfaces" or a is None or b is None:
            yield key, a, b
            continue
        states = ("admin_state", "oper_state", "line_protocol", "speed", "duplex")
        if any(a[k] != b[k] for k in states):
            yield key, {k: a[k] for k in states}, {k: b[k] for k in states}
        counters = [k for k in COUNTERS if None not in (a[k], b[k]) and a[k] != b[k]]
        if counters:
            yield key, {k: a[k] for k in counters}, {k: b[k] for k in counters}


def indexed_links(doc):
    return {
        tuple((e["device_id"], e["interface_id"], e["name"]) for e in pair): pair
        for pair in doc["topology"]["links"]
    }


def _compare_topology(baseline, current, differences, warnings):
    if any(s["topology"]["status"] != "complete" for s in (baseline, current)):
        return
    a_links, b_links = indexed_links(baseline), indexed_links(current)
    ids = [{d["netbox_id"] for d in doc["devices"]} for doc in (baseline, current)]
    shared_ids = ids[0] & ids[1]
    for key in sorted(a_links.keys() ^ b_links.keys()):
        if not any(side[0] in shared_ids for side in key):
            continue
        label = f"interface IDs {key[0][1]} and {key[1][1]}"
        differences.append((None, "topology", label, a_links.get(key), b_links.get(key)))
    if a_links != b_links:
        warnings.append("Documented links differ between captures.")


def compare(baseline, current):
    for doc in (baseline, current):
        validate_snapshot(doc)
    if baseline["mode"] != current["mode"]:
        raise ValueError("Capture modes differ")
    age = utc(current["started_at"]) - utc(baseline["finished_at"])
    if age < timedelta(0) and baseline != current:
        raise ValueError("Snapshots are reversed or overlap")
    warnings = []
    if age > timedelta(days=1):
        warnings.append("Baseline is over 24 hours older than the incident.")
    for label, doc in (("Baseline", baseline), ("Current", current)):
        if utc(doc["finished_at"]) - utc(doc["started_at"]) > timedelta(minutes=5):
            warnings.append(f"{label} capture spans more than five minutes.")
        status = doc["topology"]["status"]
        if status != "complete":
            warnings.append(f"{label} topology {status}.")
    before, after = ({d["name"]: d for d in doc["devices"]} for doc in (baseline, current))
    differences = []
    for name in sorted(before.keys() | after.keys()):
        a, b = before.get(name), after.get(name)
        if not a or not b or any(a[k] != b[k] for k in ("address", "netbox_id")):
            differences.append(
                (
                    name,
                    "coverage",
                    "identity",
                    "present" if a else "absent",
                    "changed" if a and b else "present" if b else "absent",
                )
            )
            continue
        if baseline["mode"] == "mock":
            continue
        for section in ("interfaces", "routes", "bgp"):
            x, y = a["evidence"][section], b["evidence"][section]
            if any(s["status"] not in ("success", "not_configured") for s in (x, y)):
                differences.append((name, "coverage", section, x["status"], y["status"]))
                continue
            if x["status"] != y["status"]:
                differences.append((name, "process", section, x["status"], y["status"]))
            differences.extend(
                (name, section, *delta) for delta in _changes(section, x["items"], y["items"])
            )
    _compare_topology(baseline, current, differences, warnings)
    return differences, warnings
