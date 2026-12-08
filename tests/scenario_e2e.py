"""End-to-end scenario driver against a running instance.

Usage:
    python tests/scenario_e2e.py http://127.0.0.1:5000

Exercises the full operator flow and prints a JSON summary that the final
report can quote.  It assumes a freshly started container (seed table, no
announcements, no candidate).

Beyond the original gate flow (stage -> preflight -> blocked publish ->
withdraw -> publish), it demonstrates the shared prefix index:

  * staging reuses the active table's index nodes instead of rebuilding,
  * a row-order-only candidate shares the whole index yet still changes
    which authorization the page shows as the hit basis after publish,
  * clearing a candidate reclaims its private index nodes.

Key invariants are asserted; the script exits non-zero on any failure.
"""

import json
import sys
import urllib.error
import urllib.request


def call(base, method, path, payload=None):
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(
        base + path,
        data=data,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.load(resp)
    except urllib.error.HTTPError as exc:
        return exc.code, json.load(exc)


def check(condition, label):
    if not condition:
        raise AssertionError(label)
    print(f"PASS: {label}", file=sys.stderr)


def main(base):
    out = {}

    step = []
    for prefix, origin in [
        ("10.1.0.0/16", "AS65001"),   # accepted
        ("10.1.2.0/24", "65001"),     # rejected: violates max_len 16
        ("10.1.0.0/16", "AS65002"),   # rejected: origin mismatch
        ("172.20.0.0/20", "AS65003"),  # accepted
    ]:
        status, body = call(base, "POST", "/api/announcements",
                            {"prefix": prefix, "origin": origin})
        step.append({"prefix": prefix, "origin": origin, "status": status,
                     "accepted": body["announcement"]["accepted"]})
    out["add_all"] = step
    out["state_after_add"] = call(base, "GET", "/api/state")[1]

    # Candidate drops the 10/8 authorization and narrows 172.16/12 to /20-only
    # rows that still authorize 172.20.0.0/20 (it is /20, so it stays).
    candidate = "\n".join([
        "192.168.0.0/16 24 65002",
        "172.16.0.0/12 20 65003",
        "203.0.113.0/24 24 65010",
    ])
    status, body = call(base, "POST", "/api/candidate",
                        {"authorizations": candidate})
    out["stage"] = {"status": status, "rows": body["candidate"]["rows"],
                    "index": body["index"]}
    check(status == 200, "stage candidate")
    check(body["index"]["shared_nodes"] > 0,
          "candidate index reuses active-table nodes")
    check(body["index"]["candidate_nodes"] - body["index"]["shared_nodes"] <= 40,
          "only the changed rows were re-indexed")

    status, body = call(base, "POST", "/api/preflight")
    out["preflight_before"] = {"status": status, **body["preflight"]}

    status, body = call(base, "POST", "/api/publish")
    out["publish_blocked"] = {"status": status,
                              "published": body.get("published"),
                              "affected": body.get("preflight", {}).get("affected")}
    check(status == 409 and body.get("published") is False,
          "publish blocked while an announcement would regress")
    out["state_after_block"] = call(base, "GET", "/api/state")[1]
    check(len(out["state_after_block"]["table"]) == 4,
          "blocked publish keeps the old table in force")
    verdicts = {(a["prefix"], a["origin"]): a["accepted"]
                for a in out["state_after_block"]["announcements"]}
    check(verdicts.get(("10.1.0.0/16", "AS65001")) is True,
          "announcements still judged by the active table while blocked")

    # Withdraw the blocking announcement; the other rejected ones were never
    # accepted and do not gate.
    status, body = call(base, "DELETE", "/api/announcements",
                        {"prefix": "10.1.0.0/16", "origin": "AS65001"})
    out["withdraw"] = {"status": status, **body}

    status, body = call(base, "POST", "/api/preflight")
    out["preflight_after_withdraw"] = {"status": status, **body["preflight"]}

    status, body = call(base, "POST", "/api/publish")
    out["publish_after_withdraw"] = {
        "status": status,
        "published": body.get("published"),
        "previous_rows": body.get("previous_rows"),
        "active_rows": body.get("active_rows"),
        "index": body.get("index"),
    }
    check(status == 200 and body.get("published") is True,
          "publish passes once the blocking announcement is withdrawn")
    check(body["index"]["shared_with_previous"] > 0,
          "published table kept the staged index (shared with previous table)")

    # --- Row-order-only swap ---------------------------------------------
    # Extend the table with two rows that both authorize 10.1.2.0/24 AS65001;
    # the first one in row order is the reported hit basis.
    widened = "\n".join([
        "192.168.0.0/16 24 65002",
        "172.16.0.0/12 20 65003",
        "203.0.113.0/24 24 65010",
        "10.0.0.0/8 24 65001",
        "10.1.0.0/16 24 65001",
    ])
    status, body = call(base, "POST", "/api/candidate",
                        {"authorizations": widened})
    check(status == 200, "stage widened table")
    status, body = call(base, "POST", "/api/publish")
    check(status == 200, "publish widened table")
    status, body = call(base, "GET", "/api/state")
    verdict = {a["prefix"]: a for a in body["announcements"]}["10.1.2.0/24"]
    out["before_swap"] = verdict
    check(verdict["accepted"] and verdict["authorization"]["prefix"] == "10.0.0.0/8",
          "before swap the /8 row is the hit basis")

    swapped = "\n".join([
        "192.168.0.0/16 24 65002",
        "172.16.0.0/12 20 65003",
        "203.0.113.0/24 24 65010",
        "10.1.0.0/16 24 65001",
        "10.0.0.0/8 24 65001",
    ])
    status, body = call(base, "POST", "/api/candidate",
                        {"authorizations": swapped})
    out["stage_swap"] = {"status": status, "index": body["index"]}
    check(status == 200, "stage row-order swap")
    check(body["index"]["shared_nodes"] == body["index"]["candidate_nodes"],
          "row-order swap reuses the entire index (no row content changed)")
    status, body = call(base, "POST", "/api/publish")
    out["publish_swap"] = {"status": status, "index": body.get("index")}
    check(status == 200, "publish row-order swap (same rows, clean gate)")
    status, body = call(base, "GET", "/api/state")
    verdict = {a["prefix"]: a for a in body["announcements"]}["10.1.2.0/24"]
    out["after_swap"] = verdict
    check(verdict["accepted"] and verdict["authorization"]["prefix"] == "10.1.0.0/16",
          "after swap the page shows the new table's hit basis")

    # --- Index reclamation ------------------------------------------------
    status, body = call(base, "POST", "/api/candidate",
                        {"authorizations": "198.51.100.0/24 24 65010"})
    staged_live = body["index"]["live_nodes"]
    status, body = call(base, "DELETE", "/api/candidate")
    cleared_live = body["index"]["live_nodes"]
    out["reclaim"] = {"live_while_staged": staged_live,
                      "live_after_clear": cleared_live}
    check(cleared_live < staged_live,
          "clearing the candidate reclaims its private index nodes")

    out["state_final"] = call(base, "GET", "/api/state")[1]

    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000")
