"""Local investigation reports. No ticket or external handoff."""

from uuid import uuid4

from incidentpack.comparison import compare
from incidentpack.correlation import correlate
from incidentpack.detection import SEVERITY, detect
from incidentpack.reporting.snapshot import publish
from incidentpack.snapshot import incomplete


def investigate(baseline, current):
    changes, warnings = compare(baseline, current)
    findings = detect(changes, baseline, current)
    partial = (
        incomplete(current)
        or incomplete(baseline)
        or any(f["section"] == "coverage" for f in findings)
    )
    if current["mode"] == "mock":
        warnings.append("Mock capture skipped all SSH and NetBox reads.")
    if partial:
        warnings.append("Incomplete coverage. Unobserved changes cannot be ruled out.")
    causes, impact = correlate(baseline, current, findings, warnings)
    severity = min((f["severity"] for f in findings), key=SEVERITY.index, default="info")
    return {
        "investigation_schema_version": 1,
        "baseline_window": [baseline["started_at"], baseline["finished_at"]],
        "current_window": [current["started_at"], current["finished_at"]],
        "topology_status": current["topology"]["status"],
        "mode": current["mode"],
        "baseline_id": baseline["capture_id"],
        "current_id": current["capture_id"],
        "coverage": current["coverage"],
        "severity": severity,
        "observations": findings,
        "probable_causes": causes,
        "potential_impact": impact,
        "limitations": warnings,
        "exit_code": 1 if partial else 3 if severity != "info" else 0,
    }


def markdown(report):
    counts = report["coverage"]
    lines = [
        "# Network investigation",
        "",
        f"**{report['severity'].upper()}** · {report['mode']} · "
        f"{counts['success']}/{counts['requested']} devices complete",
        "",
        f"Baseline `{report['baseline_id']}` · Current `{report['current_id']}`",
    ]

    def section(title, entries, empty, limit=5):
        lines.extend(["", f"## {title}", ""])
        lines.extend(f"- {entry}" for entry in entries[:limit] or [empty])
        if len(entries) > limit:
            lines.append(f"- {len(entries) - limit} more in JSON")

    def explanation(entry, text):
        refs = entry["evidence"]
        refs_text = ", ".join(refs[:4]) + (", …" if len(refs) > 4 else "")
        return f"{text} ({entry['confidence']} confidence, {refs_text})"

    def observation(f):
        detail = f["rule"].replace("_", " ").lower()
        old, new = f["before"], f["after"]
        if f["rule"] == "INTERFACE_ERRORS_INCREASED":
            detail = ", ".join(f"{k.replace('_', ' ')} +{new[k] - v}" for k, v in old.items())
        elif f["rule"] == "BGP_ADJACENCY_LOST":
            detail += " (established → " + (new["state"] if new else "absent") + ")"
        elif f["rule"] == "BGP_PREFIX_REDUCTION":
            detail += f" ({old['prefixes_received']} → {new['prefixes_received']})"
        elif f["section"] == "coverage":
            detail += f" ({old} → {new})"
        return f"{f['id']} · {f['device'] or 'Inventory'} · {f['resource']} · {detail}"

    section(
        "Probable causes",
        [explanation(c, c["summary"]) for c in report["probable_causes"]],
        "Insufficient evidence to attribute a cause.",
    )
    ordered = sorted(report["observations"], key=lambda f: SEVERITY.index(f["severity"]))
    section(
        "Confirmed observations",
        [observation(f) for f in ordered],
        "No comparable changes detected.",
        10,
    )
    section(
        "Potential downstream impact",
        [
            explanation(
                i, f"{i['device']} may have lost reachability to {i['prefix']} via {i['via']}"
            )
            for i in report["potential_impact"]
        ],
        "No corroborated downstream dependency.",
    )
    section(
        "Evidence limitations",
        [
            *report["limitations"],
            "Capture windows do not establish event order. Application reachability was not tested.",
        ],
        "",
    )
    return "\n".join(lines) + "\n"


def write_investigation(directory, report):
    stem = directory / f"investigation-{uuid4()}"
    return publish(stem.with_suffix(".json"), report), publish(
        stem.with_suffix(".md"), markdown(report)
    )
