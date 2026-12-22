"""Normalize selected IOS-XE fields without retaining descriptions or CLI transcripts."""

from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Network
from typing import Any

_INTERFACE = r"[A-Za-z][A-Za-z0-9./:_-]{0,79}"
_LINK = re.compile(
    rf"^({_INTERFACE}) is (administratively down|up|down|reset|deleted)"
    r"(?: \([^)]*\))?, line protocol is (up|down|lowerlayerdown|unknown)"
    r"(?: \([^)]*\))?\s*$",
    re.I,
)
_COUNTERS = {
    "input_errors": re.compile(r"(\d+) input errors\b"),
    "output_errors": re.compile(r"(\d+) output errors\b"),
    "crc_errors": re.compile(r"(\d+) CRC\b"),
    "output_drops": re.compile(r"Total output drops:\s*(\d+)"),
}
_MEDIA = re.compile(
    r"\s*(full|half|auto|unknown)[ -]duplex,\s*"
    r"(\d+(?:\.\d+)?\s*[kmgt]?b[/p]s|auto[- ]speed|unknown)(?=,|$)",
    re.I,
)


def parse_interfaces(text: str) -> list[dict[str, Any]]:
    """Counters are cumulative. Absent counters are unknown, never inferred zero."""
    rows = []
    seen = set()
    current = None
    for line in text.splitlines():
        if match := _LINK.fullmatch(line):
            name, link, protocol = match.groups()
            if name in seen:
                raise ValueError("Duplicate interface")
            seen.add(name)
            disabled = link.lower() == "administratively down"
            current = {
                "name": name,
                "admin_state": "down" if disabled else "up",
                "oper_state": "down" if disabled else link.lower(),
                "line_protocol": protocol.lower(),
                "speed": None,
                "duplex": None,
                **dict.fromkeys(_COUNTERS),
            }
            rows.append(current)
        elif line and not line[0].isspace():
            raise ValueError("Unexpected interface header")
        elif current is not None:
            if match := _MEDIA.match(line):
                current.update(duplex=match[1].lower(), speed=match[2])
            if re.match(
                r"\s*(?:\d+ (?:input|output) errors|Input queue:|Total output drops:)", line
            ):
                for key, pattern in _COUNTERS.items():
                    if count := pattern.search(line):
                        current[key] = int(count[1])
    if not rows:
        raise ValueError("No interface records")
    return rows


_PROTOCOLS = {
    "C": "connected",
    "L": "local",
    "S": "static",
    "B": "bgp",
    "O": "ospf",
    "D": "eigrp",
    "R": "rip",
    "i": "isis",
}
_ROUTE = re.compile(
    r"^([A-Za-z][*+%p]?(?:\s+(?:IA|E[12]|N[12]|EX|L[12]|su|ia))?)\s+"
    r"([\d.]+)(?:/(\d+))?(?:\s+(.*))?$"
)
_AGE = r"(?:\d{2}:[0-5]\d:[0-5]\d|\d+y\d+w|\d+w\d+d|\d+d\d+h|\d+h\d+m)"
_VIA = re.compile(
    rf"\[(\d+)/(\d+)\] via ([\d.]+)(?:,\s*{_AGE})?(?:,\s*({_INTERFACE}))?"
)


def _subnet_group(header: IPv4Network, variable: bool) -> IPv4Network:
    # Fixed-mask IOS headers show the inherited mask, not the major network's
    # boundary. For example, 10.0.0.0/24 can introduce siblings across 10/8.
    if variable:
        return header
    first = header.network_address.packed[0]
    major = 8 if first < 128 else 16 if first < 192 else 24
    return header.supernet(new_prefix=min(major, header.prefixlen))


def _gateway_network(line: str):
    if line == "Gateway of last resort is not set":
        return None
    gateway = re.fullmatch(r"Gateway of last resort is \S+ to network ([\d.]+)", line)
    if not gateway:
        raise ValueError("Incomplete gateway declaration")
    return IPv4Address(gateway[1])


def _route_path(line: str, prefix: str, protocol: str) -> dict[str, Any]:
    hop = distance = metric = interface = None
    if path := _VIA.fullmatch(line):
        distance, metric = int(path[1]), int(path[2])
        hop = str(IPv4Address(path[3]))
        interface = path[4]
    elif direct := re.fullmatch(rf"is directly connected,\s*({_INTERFACE})", line):
        interface = direct[1]
    else:
        raise ValueError("Unknown route path")
    return {
        "prefix": prefix,
        "protocol": protocol,
        "next_hop": hop,
        "interface": interface,
        "distance": distance,
        "metric": metric,
    }


def _validate_gateway_routes(gateway_network, rows):
    if gateway_network is not None and not rows:
        raise ValueError("Missing routes for configured gateway")
    if gateway_network == IPv4Address("0.0.0.0") and not any(
        r["prefix"] == "0.0.0.0/0" for r in rows
    ):
        raise ValueError("Missing advertised default route")


def parse_routes(text: str) -> list[dict[str, Any]]:
    """Parse the default IPv4 table, retaining one row per equal-cost path."""
    rows = []
    in_table = False
    gateway_network = None
    group_network = None
    expected_subnets = 0
    group_prefixes: set[str] = set()
    inherited = prefix = protocol = None
    pending = False
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("Gateway of last resort "):
            if in_table:
                raise ValueError("Repeated routing table header")
            gateway_network = _gateway_network(line)
            in_table = True
            continue
        if not in_table or not line:
            continue
        if group := re.fullmatch(
            r"([\d.]+/\d+) is (variably )?subnetted,\s*(\d+) subnets?(?:,\s*\d+ masks?)?", line
        ):
            if pending or len(group_prefixes) < expected_subnets:
                raise ValueError("Incomplete subnet group")
            expected_subnets = int(group[3])
            group_prefixes.clear()
            header = IPv4Network(group[1])
            group_network = _subnet_group(header, bool(group[2]))
            inherited = None if group[2] else header.prefixlen
            prefix = None
            continue
        if route := _ROUTE.fullmatch(line):
            if pending or (route[3] is None and inherited is None):
                raise ValueError("Incomplete route")
            network = IPv4Network(f"{route[2]}/{route[3] or inherited}")
            if group_network is not None and len(group_prefixes) < expected_subnets:
                if not network.subnet_of(group_network) or (
                    inherited is not None and network.prefixlen != inherited
                ):
                    raise ValueError("Route outside incomplete subnet group")
            prefix = str(network)
            code = route[1][0]
            protocol = _PROTOCOLS.get(code, code)
            line = route[4] or ""
            pending = True
            if not line:
                continue
        if prefix is None:
            raise ValueError("Missing route prefix")
        rows.append(_route_path(line, prefix, protocol))
        # Multiple next hops for the same prefix count as one advertised subnet.
        if len(group_prefixes) < expected_subnets:
            group_prefixes.add(prefix)
            if len(group_prefixes) == expected_subnets:
                inherited = None
        pending = False
    if not in_table or pending or len(group_prefixes) < expected_subnets:
        raise ValueError("Incomplete route table")
    _validate_gateway_routes(gateway_network, rows)
    return rows


def parse_bgp(text: str) -> list[dict[str, Any]]:
    """An integer State/PfxRcd, including zero, means Established."""
    rows = []
    seen = set()
    header = False
    for line in text.splitlines():
        fields = line.split()
        if not fields:
            continue
        if fields[0] == "Neighbor" and fields[-1] == "State/PfxRcd":
            header = True
            continue
        if not header:
            continue
        if len(fields) < 10 or not all(n.isdecimal() for n in fields[3:8]):
            raise ValueError("Incomplete BGP row")
        neighbor = str(IPv4Address(fields[0]))
        if neighbor in seen:
            raise ValueError("Duplicate BGP neighbor")
        seen.add(neighbor)
        parts = fields[2].split(".")
        if len(parts) == 2 and all(p.isdecimal() and int(p) <= 65535 for p in parts):
            asn = int(parts[0]) * 65536 + int(parts[1])
        elif len(parts) == 1 and parts[0].isdecimal() and int(parts[0]) <= 4294967295:
            asn = int(parts[0])
        else:
            raise ValueError("Invalid BGP AS")
        if not re.fullmatch(r"never|\d+:\d+:\d+|(?:\d+[ywdhm])+", fields[8]):
            raise ValueError("Invalid neighbor uptime")
        value = " ".join(fields[9:]).lower()
        prefixes = int(value) if value.isdecimal() else None
        if prefixes is None and value not in {
            "idle",
            "idle (admin)",
            "idle (pfxct)",
            "active",
            "connect",
            "opensent",
            "openconfirm",
            "established",
        }:
            raise ValueError("Unrecognized BGP state")
        rows.append(
            {
                "neighbor": neighbor,
                "remote_as": asn,
                "uptime": fields[8],
                "state": "established" if prefixes is not None else value,
                "prefixes_received": prefixes,
            }
        )
    if not header:
        raise ValueError("Missing neighbor table")
    return rows
