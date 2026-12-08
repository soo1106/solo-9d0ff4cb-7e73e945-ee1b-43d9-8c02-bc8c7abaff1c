"""Tests for the route-origin authorization preflight tool.

Run with:  python -m unittest discover -s tests -v
"""

import gc
import ipaddress
import json
import sys
import unittest
import weakref
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app as webapp  # noqa: E402
from app import (  # noqa: E402
    Announcement,
    Authorization,
    AuthorizationTable,
    Store,
    ValidationError,
    affected_announcements,
    index_stats,
    normalize_asn,
    parse_authorization_list,
    parse_authorization_text,
    parse_prefix,
)

class ParsingTests(unittest.TestCase):
    def test_prefix_requires_canonical_form(self):
        with self.assertRaises(ValidationError):
            parse_prefix("10.0.0.1/8")
        with self.assertRaises(ValidationError):
            parse_prefix("2001:db8::/32")
        self.assertEqual(parse_prefix("10.0.0.0/8").text, "10.0.0.0/8")

    def test_asn_forms(self):
        for raw in (65001, "65001", "AS65001", "as65001", " AS 65001 "):
            self.assertEqual(normalize_asn(raw), 65001)
        with self.assertRaises(ValidationError):
            normalize_asn("AS-1")

    def test_text_table_parsing(self):
        table = parse_authorization_text(
            """
            # comment
            10.0.0.0/8 16 AS65001
            192.168.0.0/16,24,65002
            """
        )
        self.assertEqual(len(table), 2)
        self.assertEqual(table.rows[1].origin, 65002)

    def test_two_token_shorthand_uses_prefix_length_as_max(self):
        table = parse_authorization_text("10.0.0.0/8 65001")
        self.assertEqual(table.rows[0].max_len, 8)
        self.assertEqual(table.rows[0].origin, 65001)

    def test_json_table_parsing(self):
        table = parse_authorization_list(
            {"authorizations": [{"prefix": "10.0.0.0/8", "max_len": 16, "origin": "AS65001"}]}
        )
        self.assertEqual(table.rows[0].max_len, 16)

    def test_max_len_must_not_be_shorter_than_prefix(self):
        with self.assertRaises(ValidationError):
            parse_authorization_text("10.0.0.0/8 7 65001")


class MatchingTests(unittest.TestCase):
    def setUp(self):
        self.table = AuthorizationTable(
            [Authorization(parse_prefix("10.0.0.0/8"), 16, 65001)]
        )

    def test_all_three_conditions(self):
        # covered, within max length, origin matches
        ok = Announcement(parse_prefix("10.1.0.0/16"), 65001)
        self.assertTrue(self.table.evaluate(ok)[0])
        # outside the authorized prefix
        outside = Announcement(parse_prefix("11.0.0.0/16"), 65001)
        self.assertFalse(self.table.evaluate(outside)[0])
        # more specific than max length
        too_specific = Announcement(parse_prefix("10.1.2.0/24"), 65001)
        self.assertFalse(self.table.evaluate(too_specific)[0])
        # origin mismatch
        wrong_origin = Announcement(parse_prefix("10.1.0.0/16"), 65002)
        self.assertFalse(self.table.evaluate(wrong_origin)[0])

    def test_multiple_rows_and_order(self):
        table = AuthorizationTable(
            [
                Authorization(parse_prefix("10.0.0.0/8"), 16, 65001),
                Authorization(parse_prefix("10.0.0.0/8"), 24, 65001),
            ]
        )
        accepted, row = table.evaluate(Announcement(parse_prefix("10.1.2.0/24"), 65001))
        self.assertTrue(accepted)
        self.assertEqual(row.max_len, 24)

    def test_default_route_row(self):
        table = AuthorizationTable(
            [Authorization(parse_prefix("0.0.0.0/0"), 32, 65001)]
        )
        self.assertTrue(
            table.evaluate(Announcement(parse_prefix("203.0.113.0/24"), 65001))[0]
        )


class GateTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        original = webapp.store
        webapp.store = self.store
        self.addCleanup(lambda: setattr(webapp, "store", original))
        self.client = webapp.app.test_client()

    def json_response(self, response):
        return response.get_json()

    def add(self, prefix, origin="65001"):
        return self.client.post(
            "/api/announcements", json={"prefix": prefix, "origin": origin}
        )

    def withdraw(self, prefix, origin="65001"):
        return self.client.delete(
            "/api/announcements", json={"prefix": prefix, "origin": origin}
        )

    def stage(self, text):
        return self.client.post("/api/candidate", json={"authorizations": text})

    def test_seed_table_and_verdicts(self):
        state = self.json_response(self.client.get("/api/state"))
        self.assertEqual(len(state["table"]), 4)
        self.assertEqual(state["announcements"], [])

        self.assertEqual(self.add("10.1.0.0/16").status_code, 201)
        self.add("10.1.2.0/24")  # max_len 16 violated
        state = self.json_response(self.client.get("/api/state"))
        verdicts = {
            a["prefix"]: a["accepted"] for a in state["announcements"]
        }
        self.assertEqual(verdicts, {"10.1.0.0/16": True, "10.1.2.0/24": False})

    def test_preflight_reports_regressions_and_publish_keeps_old_table(self):
        self.add("10.1.0.0/16", "65001")
        self.add("10.1.2.0/24", "65001")  # rejected already
        self.stage("192.168.0.0/16 24 65002")  # drops the 10/8 authorization for AS65001

        preflight = self.json_response(self.client.post("/api/preflight"))["preflight"]
        self.assertFalse(preflight["ok"])
        self.assertEqual([i["prefix"] for i in preflight["affected"]], ["10.1.0.0/16"])

        publish = self.client.post("/api/publish")
        self.assertEqual(publish.status_code, 409)
        body = publish.get_json()
        self.assertFalse(body["published"])
        self.assertEqual([i["prefix"] for i in body["preflight"]["affected"]], ["10.1.0.0/16"])

        state = self.json_response(self.client.get("/api/state"))
        # old table still in force, candidate still staged
        self.assertEqual(len(state["table"]), 4)
        self.assertTrue(state["candidate"]["active"])
        self.assertEqual(
            {a["prefix"]: a["accepted"] for a in state["announcements"]},
            {"10.1.0.0/16": True, "10.1.2.0/24": False},
        )

    def test_workingset_can_change_between_preflight_and_publish(self):
        self.add("10.1.0.0/16", "65001")
        self.stage("192.168.0.0/16 24 65002")
        self.assertEqual(
            self.json_response(self.client.post("/api/preflight"))["preflight"]["count"], 1
        )

        # Withdraw the affected announcement after the preflight: publish passes.
        self.assertEqual(self.withdraw("10.1.0.0/16").status_code, 200)
        publish = self.client.post("/api/publish")
        self.assertEqual(publish.status_code, 200)
        self.assertTrue(publish.get_json()["published"])
        state = self.json_response(self.client.get("/api/state"))
        self.assertEqual([r["prefix"] for r in state["table"]], ["192.168.0.0/16"])
        self.assertFalse(state["candidate"]["active"])

    def test_new_announcement_after_clean_preflight_blocks_publish(self):
        self.stage("192.168.0.0/16 24 65002")
        self.assertTrue(
            self.json_response(self.client.post("/api/preflight"))["preflight"]["ok"]
        )
        self.assertEqual(self.add("10.1.0.0/16", "65001").status_code, 201)
        publish = self.client.post("/api/publish")
        self.assertEqual(publish.status_code, 409)
        affected = publish.get_json()["preflight"]["affected"]
        self.assertEqual([i["prefix"] for i in affected], ["10.1.0.0/16"])
        state = self.json_response(self.client.get("/api/state"))
        self.assertEqual(len(state["table"]), 4)

    def test_new_announcement_that_candidate_accepts_does_not_block(self):
        self.stage("192.168.0.0/16 24 65002\n10.0.0.0/8 24 65001")
        self.assertTrue(
            self.json_response(self.client.post("/api/preflight"))["preflight"]["ok"]
        )
        self.add("10.1.2.0/24", "65001")  # accepted before and after
        publish = self.client.post("/api/publish")
        self.assertEqual(publish.status_code, 200)
        state = self.json_response(self.client.get("/api/state"))
        verdict = state["announcements"][0]
        self.assertTrue(verdict["accepted"])
        self.assertEqual(verdict["authorization"]["max_len"], 24)

    def test_publish_requires_staged_candidate(self):
        self.assertEqual(self.client.post("/api/preflight").status_code, 409)
        self.assertEqual(self.client.post("/api/publish").status_code, 409)

    def test_duplicate_announcement_rejected(self):
        self.assertEqual(self.add("10.1.0.0/16", "65001").status_code, 201)
        self.assertEqual(self.add("10.1.0.0/16", "AS65001").status_code, 409)

    def test_withdraw_unknown_announcement(self):
        self.assertEqual(self.withdraw("10.1.0.0/16").status_code, 404)

    def test_only_accepted_to_rejected_counts(self):
        active = AuthorizationTable(
            [Authorization(parse_prefix("10.0.0.0/8"), 16, 65001)]
        )
        candidate = AuthorizationTable(
            [Authorization(parse_prefix("10.0.0.0/8"), 16, 65001)]
        )
        announcements = [
            Announcement(parse_prefix("10.1.2.0/24"), 65001),  # already rejected
            Announcement(parse_prefix("10.1.0.0/16"), 65001),  # stays accepted
        ]
        self.assertEqual(
            affected_announcements(announcements, active, candidate), []
        )


def node_for(root, prefix_text):
    """Walk a shared index to the node where ``prefix_text``'s entries live."""
    network = ipaddress.ip_network(prefix_text)
    address = int(network.network_address)
    node = root
    for depth in range(network.prefixlen):
        if node is None:
            return None
        node = node.children.get((address >> (31 - depth)) & 1)
    return node


class SharedIndexTests(unittest.TestCase):
    """Index sharing between the active table and a staged candidate."""

    def setUp(self):
        self.store = Store()
        original = webapp.store
        webapp.store = self.store
        self.addCleanup(lambda: setattr(webapp, "store", original))
        self.client = webapp.app.test_client()

    def state(self):
        return self.client.get("/api/state").get_json()

    def stage(self, text):
        return self.client.post("/api/candidate", json={"authorizations": text})

    def add(self, prefix, origin="65001"):
        return self.client.post(
            "/api/announcements", json={"prefix": prefix, "origin": origin}
        )

    def test_candidate_shares_unchanged_prefix_index(self):
        # Same four rows except 203.0.113.0/24 -> 198.51.100.0/24.
        response = self.stage(
            "10.0.0.0/8 16 65001\n"
            "192.168.0.0/16 24 65002\n"
            "172.16.0.0/12 20 65003\n"
            "198.51.100.0/24 24 65010\n"
        )
        self.assertEqual(response.status_code, 200)
        index = self.state()["index"]
        # Most of the candidate's index is the active table's own nodes.
        self.assertGreater(index["shared_nodes"], 0)
        self.assertGreaterEqual(index["shared_nodes"], index["active_nodes"] - 33)
        # Only the changed /24 path (plus path copies) was built anew.
        self.assertLessEqual(
            index["candidate_nodes"] - index["shared_nodes"], 2 * 33
        )
        # The untouched 10/8 subtree is literally the same object.
        active_root = self.store.table._index.root
        candidate_root = self.store.candidate._index.root
        self.assertIs(
            node_for(active_root, "10.0.0.0/8"),
            node_for(candidate_root, "10.0.0.0/8"),
        )
        self.assertIs(
            node_for(active_root, "192.168.0.0/16"),
            node_for(candidate_root, "192.168.0.0/16"),
        )

    def test_identical_rows_share_the_whole_index(self):
        # Reordering changes no row content: nothing needs re-indexing.
        self.stage(
            "203.0.113.0/24 24 65010\n"
            "172.16.0.0/12 20 65003\n"
            "192.168.0.0/16 24 65002\n"
            "10.0.0.0/8 16 65001\n"
        )
        self.assertIs(
            self.store.candidate._index.root, self.store.table._index.root
        )
        index = self.state()["index"]
        self.assertEqual(index["shared_nodes"], index["candidate_nodes"])

    def test_each_table_matches_in_its_own_row_order(self):
        base = AuthorizationTable(
            [
                Authorization(parse_prefix("10.0.0.0/8"), 24, 65001),
                Authorization(parse_prefix("10.1.0.0/16"), 24, 65001),
            ]
        )
        derived = AuthorizationTable(list(reversed(base.rows)), base=base)
        announcement = Announcement(parse_prefix("10.1.2.0/24"), 65001)
        # Same shared index, but each table reports its own first match.
        self.assertIs(derived._index.root, base._index.root)
        self.assertEqual(base.evaluate(announcement)[1].prefix.text, "10.0.0.0/8")
        self.assertEqual(derived.evaluate(announcement)[1].prefix.text, "10.1.0.0/16")

    def test_derived_table_matches_from_scratch_semantics(self):
        rows = [
            Authorization(parse_prefix("10.0.0.0/8"), 16, 65001),
            Authorization(parse_prefix("192.168.0.0/16"), 24, 65002),
            Authorization(parse_prefix("172.16.0.0/12"), 20, 65003),
            Authorization(parse_prefix("203.0.113.0/24"), 24, 65010),
        ]
        changed = rows[:-1] + [
            Authorization(parse_prefix("198.51.100.0/24"), 24, 65010)
        ]
        derived = AuthorizationTable(changed, base=AuthorizationTable(rows))
        fresh = AuthorizationTable(changed)
        for prefix in (
            "10.1.0.0/16", "10.1.2.0/24", "192.168.1.0/24",
            "172.20.0.0/20", "198.51.100.0/24", "203.0.113.0/24",
        ):
            for origin in (65001, 65002, 65003, 65010):
                announcement = Announcement(parse_prefix(prefix), origin)
                self.assertEqual(
                    derived.evaluate(announcement), fresh.evaluate(announcement)
                )

    def test_row_order_swap_changes_hit_basis_after_publish(self):
        webapp.store = Store(
            seed=[
                Authorization(parse_prefix("10.0.0.0/8"), 24, 65001),
                Authorization(parse_prefix("10.1.0.0/16"), 24, 65001),
            ]
        )
        self.add("10.1.2.0/24", "65001")  # both rows authorize it
        before = self.state()["announcements"][0]["authorization"]
        self.assertEqual(before["prefix"], "10.0.0.0/8")

        # Candidate is the same table with the two rows swapped.
        self.stage("10.1.0.0/16 24 65001\n10.0.0.0/8 24 65001")
        self.assertIs(
            webapp.store.candidate._index.root, webapp.store.table._index.root
        )
        # Same row multiset -> same accept/reject -> the gate stays clean.
        response = self.client.post("/api/publish")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["index"]["shared_with_previous"],
                         response.get_json()["index"]["active_nodes"])
        # The page now shows the new table's first matching authorization.
        after = self.state()["announcements"][0]["authorization"]
        self.assertEqual(after["prefix"], "10.1.0.0/16")

    def test_cleared_candidate_index_is_reclaimed(self):
        self.stage("10.0.0.0/8 16 65001\n198.51.100.0/24 24 65010")
        active_ids = {
            id(node) for node in webapp._iter_nodes(self.store.table._index.root)
        }
        candidate_nodes = list(webapp._iter_nodes(self.store.candidate._index.root))
        private_refs = [
            weakref.ref(node) for node in candidate_nodes if id(node) not in active_ids
        ]
        shared_refs = [
            weakref.ref(node) for node in candidate_nodes if id(node) in active_ids
        ]
        del candidate_nodes  # keep only weakrefs, or nothing can be reclaimed
        self.assertTrue(private_refs)
        self.assertTrue(shared_refs)  # the 10/8 path is shared
        live_while_staged = self.state()["index"]["live_nodes"]

        self.assertEqual(self.client.delete("/api/candidate").status_code, 200)
        gc.collect()
        # Nodes only the candidate used are gone; shared nodes stay alive.
        self.assertTrue(all(ref() is None for ref in private_refs))
        self.assertTrue(all(ref() is not None for ref in shared_refs))
        self.assertLess(self.state()["index"]["live_nodes"], live_while_staged)

    def test_replaced_candidate_index_is_reclaimed(self):
        self.stage("198.51.100.0/24 24 65010")
        first_nodes = list(webapp._iter_nodes(self.store.candidate._index.root))
        active_ids = {
            id(node) for node in webapp._iter_nodes(self.store.table._index.root)
        }
        private_refs = [
            weakref.ref(node) for node in first_nodes if id(node) not in active_ids
        ]
        del first_nodes  # keep only weakrefs, or nothing can be reclaimed
        self.assertTrue(private_refs)
        self.stage("203.0.113.0/24 24 65010")  # replaces the first candidate
        gc.collect()
        self.assertTrue(all(ref() is None for ref in private_refs))

    def test_repeated_publish_reclaims_superseded_indexes(self):
        self.add("10.1.0.0/16", "65001")  # stays authorized by every table below
        gc.collect()
        baseline_live = self.state()["index"]["live_nodes"]
        for i in range(6):
            self.stage(
                "10.0.0.0/8 16 65001\n"
                "192.168.0.0/16 24 65002\n"
                "172.16.0.0/12 20 65003\n"
                f"203.0.113.0/24 24 {65010 + i}\n"
            )
            response = self.client.post("/api/publish")
            self.assertEqual(response.status_code, 200)
        gc.collect()
        # Without reclamation each cycle would leak ~50 nodes; live count
        # stays at the active table's own footprint instead.
        self.assertLessEqual(
            self.state()["index"]["live_nodes"], baseline_live + 5
        )

    def test_blocked_publish_keeps_active_table_and_verdicts(self):
        self.add("10.1.0.0/16", "65001")
        self.stage("192.168.0.0/16 24 65002")  # drops the 10/8 authorization
        active_before = self.store.table
        response = self.client.post("/api/publish")
        self.assertEqual(response.status_code, 409)
        # The very same table object stays in force; the candidate stays staged.
        self.assertIs(self.store.table, active_before)
        self.assertIsNotNone(self.store.candidate)
        verdicts = {a["prefix"]: a["accepted"] for a in self.state()["announcements"]}
        self.assertEqual(verdicts, {"10.1.0.0/16": True})

    def test_invalid_candidate_is_rejected_without_touching_state(self):
        self.add("10.1.0.0/16", "65001")
        response = self.stage("10.0.0.0/8 7 65001")  # max_len below prefix length
        self.assertEqual(response.status_code, 400)
        self.assertIsNone(self.store.candidate)
        verdicts = {a["prefix"]: a["accepted"] for a in self.state()["announcements"]}
        self.assertEqual(verdicts, {"10.1.0.0/16": True})

    def test_state_reports_index_stats(self):
        index = self.state()["index"]
        self.assertIsNone(index["candidate_nodes"])
        self.assertGreater(index["active_nodes"], 0)
        self.assertGreaterEqual(index["live_nodes"], index["active_nodes"])
        self.stage("10.0.0.0/8 16 65001")
        index = self.state()["index"]
        # Removing the other three seed rows path-copies the root, so the
        # candidate reuses everything except that one copied node.
        self.assertGreaterEqual(
            index["shared_nodes"], index["candidate_nodes"] - 2
        )
        stats = index_stats(self.store.table, self.store.candidate)
        self.assertEqual(stats["shared_nodes"], index["shared_nodes"])


if __name__ == "__main__":
    unittest.main()
