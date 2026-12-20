import unittest
from pathlib import Path

from incidentpack.parsers.iosxe import parse_bgp, parse_interfaces, parse_routes


def fixture(name):
    return (Path(__file__).parent / "fixtures" / "iosxe" / (name + ".txt")).read_text()


class IOSXEParserTests(unittest.TestCase):
    def test_interface_records_do_not_forward_descriptions_or_inherit_counters(self):
        ethernet, loopback = parse_interfaces(fixture("interfaces/healthy"))
        self.assertEqual(ethernet["name"], "GigabitEthernet1")
        self.assertEqual(ethernet["line_protocol"], "up")
        self.assertEqual(ethernet["input_errors"], 0)
        self.assertIsNone(loopback["input_errors"])
        self.assertIsNone(loopback["speed"])
        self.assertNotIn("PRIVATE", str(ethernet))

    def test_admin_down_is_distinct_from_link_down(self):
        disabled, down = parse_interfaces(fixture("interfaces/admin_down"))
        self.assertEqual(disabled["admin_state"], "down")
        self.assertEqual(down["admin_state"], "up")
        self.assertEqual(down["oper_state"], "down")

    def test_interface_errors(self):
        (row,) = parse_interfaces(fixture("interfaces/crc_errors"))
        self.assertEqual((row["speed"], row["duplex"]), ("10Gb/s", "full"))
        self.assertEqual((row["input_errors"], row["output_errors"]), (12, 3))
        self.assertEqual((row["crc_errors"], row["output_drops"]), (4, 2))

    def test_default_connected_and_local(self):
        default, connected, local = parse_routes(fixture("routes/default_route"))
        self.assertEqual(
            default,
            {
                "prefix": "0.0.0.0/0",
                "protocol": "static",
                "next_hop": "192.0.2.1",
                "distance": 1,
                "metric": 0,
                "interface": None,
            },
        )
        self.assertEqual(connected["interface"], "GigabitEthernet1")
        self.assertIsNone(connected["next_hop"])
        self.assertEqual(local["prefix"], "192.0.2.10/32")

    def test_wrapped_multipath_routes_preserve_each_next_hop(self):
        first, second, bgp = parse_routes(fixture("routes/multiple_next_hops"))
        self.assertEqual(first["prefix"], second["prefix"])
        self.assertEqual([first["next_hop"], second["next_hop"]], ["192.0.2.2", "192.0.2.3"])
        self.assertEqual((second["protocol"], second["metric"]), ("ospf", 20))
        self.assertEqual(bgp["protocol"], "bgp")
        self.assertIsNone(bgp["interface"])

    def test_inherited_mask_and_empty_table(self):
        rows = parse_routes(fixture("routes/no_default_route"))
        self.assertEqual([r["prefix"] for r in rows], ["10.0.0.0/24", "10.0.1.0/24"])
        self.assertEqual(parse_routes("Gateway of last resort is not set"), [])

    def test_gateway_must_not_claim_a_missing_default(self):
        header, routes = fixture("routes/default_route").split("\n\n")
        self.assertEqual(
            parse_routes("Codes: C - connected\nGateway of last resort is not set\n"), []
        )
        for text in (header, header + "\n" + routes.split("\n", 1)[1], "Gateway of last resort is"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_routes(text)

    def test_subnet_counts_require_distinct_completed_prefixes(self):
        header, group, first, second = fixture("routes/no_default_route").splitlines()
        other_group = fixture("routes/default_route").splitlines()[-3:]
        for lines in ([group], [group, first], [group, first, *other_group], other_group[:-1]):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                parse_routes("\n".join([header, *lines]))

        multipath = [header, group, second, "  [110/2] via 10.0.0.3, GigabitEthernet3"]
        with self.assertRaises(ValueError):
            parse_routes("\n".join(multipath))
        self.assertEqual(len(parse_routes("\n".join([*multipath, first]))), 3)

    def test_unrelated_routes_cannot_complete_a_subnet_group(self):
        header, group, first, second = fixture("routes/no_default_route").splitlines()
        variable, connected, local = fixture("routes/default_route").splitlines()[-3:]
        outside = "S 203.0.113.0/24 [1/0] via 192.0.2.1"
        for declaration, member, unrelated in (
            (group, first, outside),
            (group, first, "S* 0.0.0.0/0 [1/0] via 192.0.2.1"),
            (group, first, "L 10.0.0.1/32 is directly connected, GigabitEthernet2"),
            (variable, connected, outside),
            (variable, connected, local.replace("192.0.2.10", "192.0.3.10")),
        ):
            with self.subTest(unrelated=unrelated), self.assertRaises(ValueError):
                parse_routes("\n".join([header, declaration, member, unrelated]))
        rows = parse_routes("\n".join([header, group, first, second, outside]))
        self.assertEqual(rows[-1]["prefix"], "203.0.113.0/24")

    def test_fixed_masks_stay_within_the_major_network(self):
        for start, sibling, outside, mask in (
            ("172.16.0.0", "172.16.1.0", "172.17.0.0", 24),
            ("192.0.2.0", "192.0.2.128", "192.0.3.0", 25),
        ):
            with self.subTest(start=start):
                table = (
                    "Gateway of last resort is not set\n"
                    f"{start}/{mask} is subnetted, 2 subnets\n"
                    f"C {start} is directly connected, Gi1\n"
                )
                rows = parse_routes(table + f"C {sibling} is directly connected, Gi2")
                self.assertEqual(rows[-1]["prefix"], f"{sibling}/{mask}")
                with self.assertRaises(ValueError):
                    parse_routes(table + f"C {outside} is directly connected, Gi2")

    def test_route_next_hop_requires_complete_details(self):
        base = "Gateway of last resort is not set\nO 192.0.2.0/24 [110/20] via 10.0.0.2"
        for tail in ("00:0", "00:01:", "01:60:00", "1d02", "00:0, GigabitEthernet1", ", Gi1"):
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                parse_routes(f"{base}, {tail}")
        for age in ("00:02:01", "1d02h", "2w3d", "1y2w"):
            with self.subTest(age=age):
                self.assertIsNone(parse_routes(f"{base}, {age}")[0]["interface"])
                self.assertEqual(parse_routes(f"{base}, {age}, Gi1")[0]["interface"], "Gi1")

    def test_bgp_established_and_zero_prefixes(self):
        (peer,) = parse_bgp(fixture("bgp/established"))
        self.assertEqual(
            peer,
            {
                "neighbor": "198.51.100.2",
                "remote_as": 65002,
                "state": "established",
                "uptime": "2d04h",
                "prefixes_received": 128,
            },
        )
        (peer,) = parse_bgp(fixture("bgp/zero_prefixes"))
        self.assertEqual(peer["remote_as"], 65538)
        self.assertEqual(peer["state"], "established")
        self.assertEqual(peer["prefixes_received"], 0)

    def test_non_established_peers(self):
        rows = parse_bgp(fixture("bgp/idle_active"))
        self.assertEqual([r["state"] for r in rows], ["idle (admin)", "active", "idle"])
        self.assertTrue(all(r["prefixes_received"] is None for r in rows))

    def test_malformed_rows_do_not_silently_become_complete_tables(self):
        for parse, text in (
            (parse_interfaces, fixture("interfaces/truncated")),
            (parse_bgp, fixture("bgp/established") + "192.0.2.1   4"),
            (parse_routes, fixture("routes/default_route") + "O  192.0.2.0/24"),
            (parse_routes, fixture("routes/multiple_next_hops").rstrip() + ","),
            (parse_routes, "Gateway of last resort is not set\nS 999.0.0.0/8 [1/0] via 192.0.2.1"),
        ):
            with self.subTest(parser=parse.__name__), self.assertRaises(ValueError):
                parse(text)
        for parse in (parse_interfaces, parse_routes, parse_bgp):
            with self.assertRaises(ValueError):
                parse("unrecognized output")
