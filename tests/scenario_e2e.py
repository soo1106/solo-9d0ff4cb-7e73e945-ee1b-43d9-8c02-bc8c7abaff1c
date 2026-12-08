"""End-to-end scenario driver against a running instance.

Usage:
    python tests/scenario_e2e.py http://127.0.0.1:5000

Exercises the full operator flow and prints a JSON summary that the final
report can quote.  It assumes a freshly started container (seed table, no
announcements, no candidate).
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
    out["stage"] = {"status": status, "rows": body["candidate"]["rows"]}

    status, body = call(base, "POST", "/api/preflight")
    out["preflight_before"] = {"status": status, **body["preflight"]}

    status, body = call(base, "POST", "/api/publish")
    out["publish_blocked"] = {"status": status,
                              "published": body.get("published"),
                              "affected": body.get("preflight", {}).get("affected")}
    out["state_after_block"] = call(base, "GET", "/api/state")[1]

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
    }
    out["state_final"] = call(base, "GET", "/api/state")[1]

    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000")
