"""Assign fixed rules and severity to observable state changes."""

from incidentpack.reporting.snapshot import COUNTERS

SEVERITY = ("critical", "high", "warning", "info")


def classify(section, key, old, new):
    if section == "coverage":
        return "COLLECTION_INCOMPLETE", "warning"
    if section == "routes" and new is None:
        if key == "0.0.0.0/0":
            return "DEFAULT_ROUTE_LOST", "critical"
        return "ROUTE_MISSING", "high"
    if section == "interfaces" and old and new:
        if set(old) <= set(COUNTERS):
            if any(new[k] < old[k] for k in old):
                return "COUNTER_RESET_OR_WRAP", "info"
            return "INTERFACE_ERRORS_INCREASED", "warning"
        if old["admin_state"] == "up" and new["admin_state"] == "down":
            return "INTERFACE_ADMIN_DOWN", "warning"
        if new["admin_state"] == "up" and any(
            old[k] == "up" and new[k] in ("down", "lowerlayerdown", "reset")
            for k in ("oper_state", "line_protocol")
        ):
            return "INTERFACE_DOWN", "high"
    if section == "bgp" and old and old["state"] == "established":
        if not new or new["state"] != "established":
            return "BGP_ADJACENCY_LOST", "high"
        previous, count = old["prefixes_received"], new["prefixes_received"]
        if (
            old["remote_as"] == new["remote_as"]
            and None not in (previous, count)
            and count < previous
        ):
            return "BGP_PREFIX_REDUCTION", "warning"
    change = "ADDED" if old is None else "REMOVED" if new is None else "CHANGED"
    return f"{section.upper()}_{change}", "info"


def detect(changes, baseline, current):
    times = [{d["name"]: d["finished_at"] for d in snap["devices"]} for snap in (baseline, current)]
    findings = []
    for name, section, key, old, new in changes:
        rule, severity = classify(section, key, old, new)
        findings.append(
            {
                "id": f"F{len(findings) + 1:04d}",
                "rule": rule,
                "severity": severity,
                "device": name,
                "section": section,
                "resource": key,
                "before": old,
                "after": new,
                "baseline_at": times[0].get(name, baseline["finished_at"]),
                "current_at": times[1].get(name, current["finished_at"]),
            }
        )
    return findings
