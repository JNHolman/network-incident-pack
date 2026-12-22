"""Explain changes only where the recorded interfaces or forwarding paths connect them."""

from collections import defaultdict
from functools import cache
from ipaddress import IPv4Address, IPv4Network

from incidentpack.comparison import indexed_links


def _links(doc, baseline):
    if any(s["topology"]["status"] != "complete" for s in (doc, baseline)):
        return {}
    names = {d["netbox_id"]: d["name"] for d in doc["devices"]}
    links = {}
    prior = indexed_links(baseline)
    for key, pair in indexed_links(doc).items():
        if key not in prior:
            continue
        if all(end["device_id"] in names for end in pair):
            a, b = ((names[e["device_id"]], e["name"]) for e in pair)
            links[a] = b
            links[b] = a
    return links


def _forwarding_lookup(devices):
    forwarding = defaultdict(dict)
    local = set()
    for device in devices:
        name = device["name"]
        for path in device["evidence"]["routes"]["items"]:
            if path["protocol"] == "local" and path["prefix"].endswith("/32"):
                local.add((name, path["interface"], path["prefix"].split("/")[0]))
            forwarding[name].setdefault(IPv4Network(path["prefix"]), []).append(path)

    @cache  # Scope to this baseline and keep the direct-only constraint in the key.
    def egress(name, address, *, direct=False):
        ip = IPv4Address(address)
        for length in range(32, -1, -1):
            paths = forwarding[name].get(IPv4Network((ip, length), strict=False))
            if paths:
                # A less-specific connected route cannot resolve an ambiguous best match.
                if direct and any(p["next_hop"] is not None for p in paths):
                    return None
                ports = {p["interface"] for p in paths}
                return next(iter(ports)) if len(ports) == 1 else None
        return None

    return egress, local


def _upstream(name, paths, links, egress, local):
    """All paths must resolve to one documented peer that owns each next hop."""
    neighbors = set()
    for path in paths:
        hop = path["next_hop"]
        if not hop:
            return None
        port = egress(name, hop, direct=True)
        if not port or path["interface"] not in (None, port):
            return None
        other = links.get((name, port))
        if not other or (*other, hop) not in local:
            return None
        neighbors.add(other[0])
    return next(iter(neighbors)) if len(neighbors) == 1 else None


def _management_failures(current, findings):
    failed = {
        d["name"]
        for d in current["devices"]
        if d["evidence"]["error_type"]
        in ("connection_timeout", "connection_failed", "connection_lost")
    }
    return [
        f for f in findings
        if f["section"] == "coverage"
        and f["resource"] == "interfaces"
        and f["after"] == "skipped"
        and f["before"] == "success"
        and f["device"] in failed
    ]


def _shared_link_failures(links, by_key, cause):
    paired = set()
    for a, b in sorted(links.items()):
        if a >= b or a[0] == b[0]:
            continue
        down = [by_key.get((*end, "INTERFACE_DOWN")) for end in (a, b)]
        if all(down):
            cause(f"Shared link disruption between {a[0]} {a[1]} and {b[0]} {b[1]}", "high", down)
            paired.update((a, b))
    return paired


def correlate(baseline, current, findings, warnings):
    causes, impact = [], []
    links = _links(current, baseline)
    by_key = {(f["device"], f["resource"], f["rule"]): f for f in findings}
    lost = {
        (f["device"], f["resource"]): f
        for f in findings
        if f["rule"] in ("ROUTE_MISSING", "DEFAULT_ROUTE_LOST")
    }
    unreliable = warnings or any(f["section"] == "coverage" for f in findings)

    def cause(text, confidence, evidence):
        if unreliable:
            confidence = {"high": "medium", "medium": "low", "low": "low"}[confidence]
        causes.append(
            {
                "summary": text,
                "confidence": confidence,
                "evidence": sorted(f["id"] for f in evidence),
            }
        )

    need_routes = bool(links and lost) or any(f["rule"] == "BGP_ADJACENCY_LOST" for f in findings)
    egress, local = _forwarding_lookup(baseline["devices"] if need_routes else ())

    paired = _shared_link_failures(links, by_key, cause)
    peer_losses = defaultdict(list)
    for (name, prefix), route in lost.items():
        paths = route["before"]
        peers = {p["next_hop"] for p in paths}
        if len(peers) == 1 and all(p["protocol"] == "bgp" for p in paths):
            peer_losses[name, paths[0]["next_hop"]].append(route)
        if not links:
            continue
        upstream = _upstream(name, paths, links, egress, local)
        if upstream is None or upstream == name:
            continue
        source = lost.get((upstream, prefix))
        if source:
            impact.append(
                {
                    "device": name,
                    "prefix": prefix,
                    "via": upstream,
                    "confidence": "low" if unreliable else "medium",
                    "evidence": [source["id"], route["id"]],
                }
            )

    for f in findings:
        name, key = f["device"], f["resource"]
        if f["rule"] == "BGP_ADJACENCY_LOST":
            port = egress(name, key)
            down = by_key.get((name, port, "INTERFACE_DOWN"))
            errors = by_key.get((name, port, "INTERFACE_ERRORS_INCREASED"))
            routes = peer_losses[name, key]
            if down:
                cause(
                    f"{name} {port} disruption may explain loss of BGP peer {key}",
                    "medium",
                    [down, f, *routes],
                )
            elif errors:
                cause(
                    f"Possible transport degradation on {name} {port} affecting BGP peer {key}",
                    "low",
                    [errors, f, *routes],
                )
            if routes:
                cause(
                    f"{name} BGP peer {key} loss may explain missing routes ({len(routes)})",
                    "medium",
                    [f, *routes],
                )
        elif f["rule"] == "INTERFACE_DOWN" and (name, key) not in paired:
            cause(f"Possible local link disruption on {name} {key}", "low", [f])
    failures = _management_failures(current, findings)
    if len(failures) > 1:
        cause(
            "Possible shared management-path failure. Device outages are unconfirmed",
            "low",
            failures,
        )
    rank = {"high": 0, "medium": 1, "low": 2}
    causes.sort(key=lambda c: (rank[c["confidence"]], -len(c["evidence"]), c["summary"]))
    return causes, impact
