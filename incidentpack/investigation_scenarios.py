"""Synthetic three-router CLI demonstrations using the production IOS-XE parsers."""

from incidentpack.collectors.iosxe import empty_iosxe_report
from incidentpack.parsers.iosxe import parse_bgp, parse_interfaces, parse_routes
from incidentpack.snapshot import now, snapshot

SCENARIOS = (
    "healthy",
    "bgp-loss",
    "missing-route",
    "interface-down",
    "errors",
    "downstream",
    "counter-reset",
    "netbox-unavailable",
    "partial",
    "independent",
)


def _device(number, name, scenario):
    started = now()
    evidence = empty_iosxe_report(status="success", error_type=None)
    down = scenario in ("interface-down", "downstream") and number in (1, 2)
    if scenario == "independent" and number == 3:
        down = True
    state = "down" if down else "up"
    errors = (
        8
        if scenario == "errors" and number == 1
        else 0
        if scenario == "counter-reset" and number == 1
        else 1
    )
    interfaces = f"""GigabitEthernet1 is {state}, line protocol is {state}
     {errors} input errors, {errors} CRC, 0 frame
     0 output errors, 0 collisions
"""
    if number == 2:
        interfaces += "GigabitEthernet2 is up, line protocol is up\n"
    routes = ["Gateway of last resort is not set"]
    if number in (1, 2) and not down:
        routes += [
            "C 192.0.2.0/30 is directly connected, GigabitEthernet1",
            f"L 192.0.2.{number}/32 is directly connected, GigabitEthernet1",
        ]
    if number == 2:
        routes += [
            "C 192.0.2.4/30 is directly connected, GigabitEthernet2",
            "L 192.0.2.5/32 is directly connected, GigabitEthernet2",
        ]
    if number == 3 and not down:
        routes += [
            "C 192.0.2.4/30 is directly connected, GigabitEthernet1",
            "L 192.0.2.6/32 is directly connected, GigabitEthernet1",
        ]
    lost = number == 2 and scenario in ("bgp-loss", "downstream", "independent")
    if number == 2 and not lost and scenario != "missing-route":
        routes.append("B 203.0.113.0/24 [20/0] via 192.0.2.1, 01:02:03")
    if number == 3 and scenario != "downstream":
        routes.append("O 203.0.113.0/24 [110/2] via 192.0.2.5, 00:01:00, GigabitEthernet1")
    evidence["interfaces"].update(status="success", items=parse_interfaces(interfaces))
    evidence["routes"].update(status="success", items=parse_routes("\n".join(routes)))
    if number == 2:
        bgp = (
            "Neighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd\n"
            "192.0.2.1 4 65001 10 12 2 0 0 00:10:00 " + ("Idle" if lost else "1")
        )
        evidence["bgp"].update(status="success", items=parse_bgp(bgp))
        if scenario == "partial":
            evidence.update(status="partial")
            evidence["routes"].update(status="failed", error_type="parse_error", items=[])
    else:
        evidence["bgp"].update(status="not_configured")
    return {
        "name": name,
        "address": f"198.51.100.{number}",
        "netbox_id": number,
        "started_at": started,
        "finished_at": now(),
        "evidence": evidence,
    }


def scenario_snapshot(scenario):
    started = now()
    devices = [_device(i, name, scenario) for i, name in enumerate(("edge", "core", "branch"), 1)]

    def end(device, port):
        return {
            "device_id": device,
            "interface_id": device * 10 + port,
            "name": f"GigabitEthernet{port}",
        }

    status = "unavailable" if scenario == "netbox-unavailable" else "complete"
    links = [[end(1, 1), end(2, 1)], [end(2, 2), end(3, 1)]] if status == "complete" else []
    topology = {
        "status": status,
        "devices": {d["name"]: status for d in devices},
        "links": links,
        "started_at": now(),
        "finished_at": now(),
    }
    return snapshot(devices, topology, started, "synthetic")
