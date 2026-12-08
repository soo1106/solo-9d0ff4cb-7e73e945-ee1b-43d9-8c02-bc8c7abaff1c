"""Tests for the route-origin authorization preflight tool.

Run with:  python -m unittest discover -s tests -v
"""

import json
import sys
import unittest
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


if __name__ == "__main__":
    unittest.main()
