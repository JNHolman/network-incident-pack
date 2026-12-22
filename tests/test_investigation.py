import json
import unittest
from copy import deepcopy
from datetime import timedelta
from unittest.mock import patch

from incidentpack.investigation_scenarios import scenario_snapshot
from incidentpack.reporting.incident import investigate, markdown
from incidentpack.reporting.snapshot import coverage, utc, validate_snapshot


def rules(report):
    return {item["rule"] for item in report["observations"]}


def items(doc, name, section):
    device = next(d for d in doc["devices"] if d["name"] == name)
    return device["evidence"][section]["items"]


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        self.before = scenario_snapshot("healthy")

    def test_downstream_requires_forwarding_and_documented_links(self):
        current = scenario_snapshot("downstream")
        first = investigate(self.before, current)
        self.assertEqual(first["exit_code"], 3)
        self.assertEqual(first["probable_causes"][0]["confidence"], "high")
        self.assertIn("Shared link", first["probable_causes"][0]["summary"])
        self.assertEqual(len(first["potential_impact"]), 1)
        self.assertEqual(first["potential_impact"][0]["via"], "core")
        self.assertEqual(first["potential_impact"][0]["device"], "branch")
        self.assertEqual(first, investigate(self.before, current))
        current["devices"].reverse()
        self.assertEqual(first, investigate(self.before, current))
        for key in ("probable_causes", "potential_impact"):
            for hypothesis in first[key]:
                self.assertTrue(
                    set(hypothesis["evidence"]) <= {f["id"] for f in first["observations"]}
                )
        current["topology"]["links"].pop()
        self.assertFalse(investigate(self.before, current)["potential_impact"])

    def test_repeated_hops_reuse_egress_only_within_one_investigation(self):
        from ipaddress import IPv4Address

        current = scenario_snapshot("healthy")
        paths = items(self.before, "branch", "routes")
        paths.extend({**paths[-1], "prefix": f"10.0.{i}.0/24"} for i in range(10))
        with patch("incidentpack.correlation.IPv4Address", wraps=IPv4Address) as lookup:
            for _ in range(2):
                result = investigate(self.before, current)
                self.assertEqual(len(result["observations"]), 10)
                lookup.assert_called_once_with("192.0.2.5")
                lookup.reset_mock()
            for doc in (self.before, current):
                doc["topology"].update(
                    status="disabled", links=[], devices={}, started_at=None, finished_at=None
                )
            self.assertEqual(len(investigate(self.before, current)["observations"]), 10)
            lookup.assert_not_called()

    def test_saved_ambiguous_interface_names_rejected_in_both_orders(self):
        links = self.before["topology"]["links"]
        links[1][0]["name"] = links[0][1]["name"]
        for _ in range(2):
            with self.assertRaises(ValueError):
                investigate(self.before, scenario_snapshot("downstream"))
            links.reverse()

    def test_session_failure_after_commands_limits_all_attributions_once(self):
        for index in (0, 1):
            baseline, current = deepcopy(self.before), scenario_snapshot("downstream")
            partial = (baseline, current)[index]
            partial["devices"][1]["evidence"].update(status="partial", error_type="session_error")
            partial["coverage"] = coverage(partial["devices"])
            report = investigate(baseline, current)
            self.assertEqual(report["exit_code"], 1)
            self.assertEqual(
                [cause["confidence"] for cause in report["probable_causes"]],
                ["medium", "low", "low"],
            )
            self.assertEqual(report["potential_impact"][0]["confidence"], "low")

    def test_alternate_path_or_missing_next_hop_ownership_suppresses_impact(self):
        for kind in ("ecmp", "unknown"):
            with self.subTest(kind=kind):
                before = deepcopy(self.before)
                branch = items(before, "branch", "routes")
                if kind == "ecmp":
                    branch.append({**branch[-1], "next_hop": "192.0.2.9"})
                else:
                    branch[-1]["next_hop"] = "192.0.2.9"
                report = investigate(before, scenario_snapshot("downstream"))
                self.assertFalse(report["potential_impact"])

    def test_peer_egress_uses_only_the_longest_unambiguous_match(self):
        current = scenario_snapshot("downstream")
        peer = {
            "prefix": "192.0.2.1/32",
            "protocol": "static",
            "next_hop": "192.0.2.6",
            "interface": "GigabitEthernet2",
            "distance": 1,
            "metric": 0,
        }
        for doc in (self.before, current):
            items(doc, "core", "routes").append(peer)
        report = investigate(self.before, current)
        self.assertIn("BGP_ADJACENCY_LOST", rules(report))
        self.assertNotIn("GigabitEthernet1 disruption may explain", markdown(report))
        # A failure on the actual egress can still explain the lost session.
        items(current, "core", "interfaces")[1]["oper_state"] = "down"
        self.assertIn(
            "GigabitEthernet2 disruption may explain", markdown(investigate(self.before, current))
        )
        for alternative in ("GigabitEthernet1", None):
            with self.subTest(alternative=alternative):
                before = deepcopy(self.before)
                items(before, "core", "routes").append({**peer, "interface": alternative})
                self.assertNotIn("disruption may explain", markdown(investigate(before, current)))

    def test_conflicting_next_hop_route_suppresses_downstream_impact(self):
        current = scenario_snapshot("downstream")
        for doc in (self.before, current):
            routes = items(doc, "branch", "routes")
            routes.append(
                {
                    "prefix": "192.0.2.5/32",
                    "protocol": "static",
                    "next_hop": "192.0.2.9",
                    "interface": "GigabitEthernet2",
                    "distance": 1,
                    "metric": 0,
                }
            )
        report = investigate(self.before, current)
        self.assertIn("ROUTE_MISSING", rules(report))
        self.assertFalse(report["potential_impact"])

    def test_multipath_order_and_uptime_are_not_changes(self):
        report = scenario_snapshot("healthy")
        for doc in (self.before, report):
            paths = items(doc, "core", "routes")
            paths.append({**paths[-1], "next_hop": "192.0.2.9"})
        items(report, "core", "routes").reverse()
        items(report, "core", "bgp")[0]["uptime"] = "1d10h"
        self.assertFalse(investigate(self.before, report)["observations"])
        items(report, "core", "routes").pop(0)
        changes = investigate(self.before, report)
        self.assertEqual(rules(changes), {"ROUTES_CHANGED"})
        self.assertEqual(changes["exit_code"], 0)

    def test_empty_routes_distinct_from_failed_command(self):
        report = scenario_snapshot("healthy")
        items(report, "core", "routes").clear()
        self.assertIn("ROUTE_MISSING", rules(investigate(self.before, report)))
        for failed in (self.before, report):
            before, current = deepcopy(self.before), deepcopy(report)
            broken = before if failed is self.before else current
            section = broken["devices"][1]["evidence"]
            section["routes"].update(status="failed", error_type="parse_error", items=[])
            section["status"] = "partial"
            broken["coverage"].update(success=2, partial=1)
            result = investigate(before, current)
            self.assertEqual(rules(result), {"COLLECTION_INCOMPLETE"})
            self.assertEqual(result["exit_code"], 1)

    def test_admin_default_and_prefix_decrease(self):
        before = self.before
        current = scenario_snapshot("healthy")
        items(before, "core", "routes").append(
            {**items(before, "core", "routes")[-1], "prefix": "0.0.0.0/0"}
        )
        items(current, "core", "interfaces")[0].update(admin_state="down", oper_state="down")
        items(current, "core", "bgp")[0]["prefixes_received"] = 0
        result = investigate(before, current)
        self.assertEqual(
            rules(result), {"INTERFACE_ADMIN_DOWN", "DEFAULT_ROUTE_LOST", "BGP_PREFIX_REDUCTION"}
        )
        self.assertEqual(result["severity"], "critical")
        self.assertFalse(result["probable_causes"])

    def test_independent_failures_and_counter_reset(self):
        report = investigate(self.before, scenario_snapshot("independent"))
        self.assertEqual(len(report["probable_causes"]), 2)
        self.assertFalse(report["potential_impact"])
        self.assertNotIn("Shared link", markdown(report))
        reset = scenario_snapshot("counter-reset")
        items(reset, "edge", "interfaces")[0]["output_errors"] = 100
        self.assertEqual(rules(investigate(self.before, reset)), {"COUNTER_RESET_OR_WRAP"})

    def test_bgp_and_errors_only_correlate_on_specific_interface(self):
        current = scenario_snapshot("bgp-loss")
        items(current, "core", "interfaces")[1]["crc_errors"] = 3
        self.assertNotIn("transport degradation", markdown(investigate(self.before, current)))
        items(current, "core", "interfaces")[0]["crc_errors"] = 3
        self.assertIn("transport degradation", markdown(investigate(self.before, current)))

    def test_stale_capture_reduces_confidence(self):
        before = self.before
        current = scenario_snapshot("bgp-loss")
        fresh = investigate(before, current)
        self.assertEqual(fresh["probable_causes"][0]["confidence"], "medium")
        for obj in [before, *before["devices"], before["topology"]]:
            for k in ("started_at", "finished_at"):
                obj[k] = (utc(obj[k]) - timedelta(days=2)).isoformat()
        report = investigate(before, scenario_snapshot("downstream"))
        self.assertIn("24 hours", markdown(report))
        self.assertEqual(report["probable_causes"][0]["confidence"], "medium")
        stale = investigate(before, current)
        self.assertEqual(stale["probable_causes"][0]["confidence"], "low")
        self.assertEqual(rules(stale), rules(fresh))

    def test_identity_mismatch_is_coverage_only(self):
        current = scenario_snapshot("missing-route")
        current["devices"][1]["address"] = "198.51.100.99"
        report = investigate(self.before, current)
        self.assertEqual(rules(report), {"COLLECTION_INCOMPLETE"})
        self.assertEqual(report["exit_code"], 1)

    def test_strict_schema_rejects_inconsistent_or_private_data(self):
        validate_snapshot(self.before)
        for path, value in (
            (["snapshot_schema_version"], True),
            (["capture_id"], "x"),
            (["finished_at"], "2025-01-01"),
            (["coverage", "success"], 5),
            (["devices", 1, "netbox_id"], 1),
            (["devices", 0, "evidence", "raw"], "PRIVATE"),
            (["devices", 0, "evidence", "interfaces", "items", 0, "secret"], "PRIVATE"),
            (["devices", 0, "evidence", "bgp", "command"], "PRIVATE"),
            (["topology", "links", 0, 0, "token"], "PRIVATE"),
            (["topology", "status"], "disabled"),
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                doc = deepcopy(self.before)
                target = doc
                for k in path[:-1]:
                    target = target[k]
                target[path[-1]] = value
                validate_snapshot(doc)

    def test_report_is_read_only_and_no_network(self):
        current = scenario_snapshot("downstream")
        original = json.dumps([self.before, current])
        with patch("socket.socket.connect") as connect:
            investigate(self.before, current)
        connect.assert_not_called()
        self.assertEqual(json.dumps([self.before, current]), original)

    def test_failed_access_does_not_claim_a_device_outage(self):
        from incidentpack.collectors.iosxe import empty_iosxe_report

        current = scenario_snapshot("healthy")
        for device in current["devices"]:
            device["evidence"] = empty_iosxe_report(status="failed", error_type="connection_failed")
        current["coverage"].update(success=0, failed=3)
        report = investigate(self.before, current)
        self.assertEqual(report["exit_code"], 1)
        self.assertEqual(rules(report), {"COLLECTION_INCOMPLETE"})
        self.assertEqual(report["probable_causes"][0]["confidence"], "low")
        self.assertIn("management-path", markdown(report))

    def test_topology_change_limits_link_attribution(self):
        current = scenario_snapshot("downstream")
        current["topology"]["links"][0][0]["interface_id"] = 10
        report = investigate(self.before, current)
        self.assertIn("TOPOLOGY_REMOVED", rules(report))
        self.assertIn("TOPOLOGY_ADDED", rules(report))
        self.assertNotIn("Shared link", markdown(report))

    def test_incomplete_collection_takes_precedence_over_actionable_findings(self):
        doc = scenario_snapshot("partial")
        items(doc, "branch", "interfaces")[0]["input_errors"] = 20
        result = investigate(self.before, doc)
        self.assertIn("INTERFACE_ERRORS_INCREASED", rules(result))
        self.assertEqual(result["exit_code"], 1)

    def test_reversed_snapshots_are_rejected(self):
        with self.assertRaises(ValueError):
            investigate(scenario_snapshot("downstream"), self.before)
