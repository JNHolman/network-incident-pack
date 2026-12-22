"""Synthetic NetBox 4.2 list responses. No live inventory requests."""

import unittest
from unittest.mock import Mock

from incidentpack.integrations.http import ApiError
from incidentpack.integrations.netbox import NetBoxClient, NetBoxSettings


def page(rows, count=None, next_url=None):
    return {"results": rows, "count": len(rows) if count is None else count, "next": next_url}


def interface(device, port=1, peer=None):
    return {
        "device": {"id": device},
        "id": device * 10 + port,
        "name": f"GigabitEthernet{port}",
        "description": "PRIVATE",
        "link_peers_type": "dcim.interface" if peer else None,
        "link_peers": [peer] if peer else [],
    }


class TopologyTests(unittest.TestCase):
    def setUp(self):
        self.http = Mock()
        self.client = NetBoxClient(
            NetBoxSettings("https://inventory.test/base", "PRIVATE"), self.http
        )
        self.match = page([{"id": 1}])
        self.start = interface(1, peer=interface(2))
        self.url = "https://inventory.test/base/api/dcim/interfaces/"

    def test_pages_are_scoped_to_target_and_reverse_links_collapse(self):
        self.http.request_json.side_effect = [
            self.match,
            page([self.start], 2, self.url + "?offset=1&limit=100&device_id=1"),
            page([interface(1, 2, interface(99))], 2),
            page([{"id": 2}]),
            page([interface(2, peer=interface(1))]),
        ]
        states, links = self.client.topology({"edge": 1, "core": 2})
        self.assertEqual(states, {"edge": "complete", "core": "complete"})
        self.assertEqual(len(links), 2)
        self.assertEqual(links[-1][1]["device_id"], 99)
        self.assertNotIn("PRIVATE", str(links))
        calls = self.http.request_json.call_args_list
        self.assertEqual(len(calls), 5)
        self.assertTrue(all(c.args[0] == "GET" for c in calls))
        self.assertEqual(calls[2].args[1], self.url)
        self.assertEqual(calls[2].kwargs["params"], {"device_id": 1, "limit": 100, "offset": 1})

    def test_selected_interfaces_must_confirm_each_other_in_either_order(self):
        edge = [self.match, page([self.start])]
        core = [page([{"id": 2}]), page([interface(2)])]
        for targets, replies in (
            ({"edge": 1, "core": 2}, edge + core),
            ({"core": 2, "edge": 1}, core + edge),
        ):
            with self.subTest(targets=list(targets)):
                self.http.request_json.side_effect = replies
                states, links = self.client.topology(targets)
                self.assertEqual(states, {"edge": "partial", "core": "partial"})
                self.assertEqual(links, [])

    def test_reciprocal_ids_cannot_share_one_local_interface_name(self):
        alias = {**interface(2, 2), "name": "GigabitEthernet1"}
        edge = [self.match, page([self.start])]
        core = [
            page([{"id": 2}]),
            page(
                [
                    interface(2, peer=interface(1)),
                    {**alias, "link_peers_type": "dcim.interface", "link_peers": [interface(3)]},
                ]
            ),
        ]
        branch = [page([{"id": 3}]), page([interface(3, peer=alias)])]
        targets = {"edge": 1, "core": 2, "branch": 3}
        for order, replies in (
            (targets, edge + core + branch),
            (dict(reversed(targets.items())), branch + core + edge),
        ):
            self.http.request_json.side_effect = replies
            states, links = self.client.topology(order)
            self.assertEqual(states, dict.fromkeys(targets, "partial"))
            self.assertEqual(links, [])

    def test_continuations_cannot_redirect_credentials_or_change_selection(self):
        for continuation in (
            "https://elsewhere.test/base/api/dcim/interfaces/?device_id=1&offset=1",
            "//elsewhere.test/base/api/dcim/interfaces/?device_id=1&offset=1",
            self.url.replace("https:", "http:") + "?device_id=1&offset=1",
            self.url.replace(".test", ".test:8443") + "?device_id=1&offset=1",
            self.url.replace("inventory", "u@inventory") + "?device_id=1&offset=1",
            "/api/other/?device_id=1&offset=1",
            "?offset=1&device_id=2",
            "?offset=0&device_id=1",
            "?device_id=1&offset=1&offset=2",
            None,
        ):
            with self.subTest(continuation=continuation):
                self.http.reset_mock()
                self.http.request_json.side_effect = [
                    self.match,
                    page([self.start], 2, continuation),
                ]
                states, links = self.client.topology({"edge": 1})
                self.assertEqual(states["edge"], "partial")
                self.assertEqual(len(links), 1)
                self.assertEqual(self.http.request_json.call_count, 2)

    def test_empty_unmatched_partial_and_unavailable_are_distinct(self):
        for responses, expected in (
            ([self.match, page([])], "complete"),
            ([self.match, page([interface(1)])], "complete"),
            ([page([])], "unmatched"),
            ([ApiError("PRIVATE")], "unavailable"),
            ([self.match, ApiError("PRIVATE")], "partial"),
            ([self.match, page([interface(3)])], "partial"),
            ([self.match, page([{"id": 1}])], "partial"),
            ([self.match, page([{**self.start, "link_peers_type": "dcim.frontport"}])], "partial"),
            ([self.match, page([{**self.start, "link_peers": [], "cable": {"id": 5}}])], "partial"),
        ):
            with self.subTest(expected=expected):
                self.http.request_json.side_effect = responses
                self.assertEqual(self.client.topology({"a": 1}), ({"a": expected}, []))
        self.http.reset_mock()
        self.assertEqual(self.client.topology({"a": None}), ({"a": "unmatched"}, []))
        self.http.request_json.assert_not_called()
