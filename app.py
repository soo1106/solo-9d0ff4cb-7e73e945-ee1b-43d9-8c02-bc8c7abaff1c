"""Route-origin authorization preflight tool.

A local Flask page that holds an active route-origin authorization table
(origin AS + covered prefix + maximum prefix length).  IPv4 announcements carry
an origin AS.  An announcement is ACCEPTED only when at least one authorization
satisfies all three conditions at once:

  1. the authorization prefix covers the announcement prefix,
  2. the announcement prefix length does not exceed the authorization's
     maximum prefix length,
  3. the origin AS matches.

Operators can add and withdraw announcements, stage a candidate table, and run
a preflight that reports which currently accepted announcements would be
rejected under the candidate.  Publishing is gated: if any un-withdrawn
announcement would go from accepted to rejected, publication is refused and the
offending prefixes/ASes are listed; the old table stays in force.  Announcements
and withdrawals remain available while a candidate is staged.  Only a clean
publish switches the whole table.
"""

from __future__ import annotations

import ipaddress
import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Optional

from flask import Flask, g, jsonify, render_template, request

app = Flask(__name__)

MAX_AS = 0xFFFFFFFF


# --------------------------------------------------------------------------
# Parsing helpers
# --------------------------------------------------------------------------


class ValidationError(ValueError):
    """Raised for malformed prefixes, AS numbers, or maximum lengths."""


class Prefix:
    """Canonical IPv4 prefix with the comparisons this tool needs."""

    __slots__ = ("network",)

    def __init__(self, network: ipaddress.IPv4Network):
        self.network = network

    @property
    def address(self) -> int:
        return int(self.network.network_address)

    @property
    def prefixlen(self) -> int:
        return self.network.prefixlen

    @property
    def last(self) -> int:
        return self.address + (1 << (32 - self.prefixlen)) - 1

    @property
    def text(self) -> str:
        return str(self.network)

    def covers(self, other: "Prefix") -> bool:
        """Every address in ``other`` lies inside ``self``."""
        return self.address <= other.address and other.last <= self.last

    def __eq__(self, other):
        if not isinstance(other, Prefix):
            return NotImplemented
        return self.address == other.address and self.prefixlen == other.prefixlen

    def __hash__(self):
        return hash((self.address, self.prefixlen))

    def __repr__(self):
        return f"Prefix({self.text})"


def parse_prefix(raw) -> Prefix:
    """Parse an IPv4 prefix. Host bits are rejected, not silently masked."""
    if isinstance(raw, Prefix):
        return raw
    text = str(raw).strip() if raw is not None else ""
    if not text:
        raise ValidationError("前缀不能为空")
    try:
        network = ipaddress.ip_network(text, strict=True)
    except ValueError as exc:
        raise ValidationError(f"无效 IPv4 前缀 {text!r}：{exc}") from exc
    if network.version != 4:
        raise ValidationError(f"仅支持 IPv4 前缀：{text!r}")
    return Prefix(network)


def normalize_asn(raw) -> int:
    """Parse ``65001``, ``AS65001`` or ``as65001``."""
    if isinstance(raw, bool):
        raise ValidationError(f"无效起源 AS：{raw!r}")
    if isinstance(raw, int):
        value = raw
    else:
        text = str(raw).strip() if raw is not None else ""
        if not text:
            raise ValidationError("起源 AS 不能为空")
        if text.lower().startswith("as"):
            text = text[2:].strip()
        if not text.isdigit():
            raise ValidationError(f"无效起源 AS：{raw!r}")
        value = int(text)
    if not 0 <= value <= MAX_AS:
        raise ValidationError(f"起源 AS 超出范围：{raw!r}")
    return value


def format_asn(value: int) -> str:
    return f"AS{value}"


def parse_max_len(raw, prefix: Prefix) -> int:
    """Maximum prefix length defaults to the authorized prefix length."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return prefix.prefixlen
    if isinstance(raw, bool):
        raise ValidationError(f"无效最大前缀长度：{raw!r}")
    if isinstance(raw, int):
        value = raw
    else:
        text = str(raw).strip()
        if not text.isdigit():
            raise ValidationError(f"无效最大前缀长度：{raw!r}")
        value = int(text)
    if value < prefix.prefixlen:
        raise ValidationError(
            f"最大前缀长度 /{value} 短于授权前缀 /{prefix.prefixlen}"
        )
    if value > 32:
        raise ValidationError(f"最大前缀长度 /{value} 超过 /32")
    return value


# --------------------------------------------------------------------------
# Core model
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Authorization:
    prefix: Prefix
    max_len: int
    origin: int

    def matches(self, announcement: "Announcement") -> bool:
        return (
            self.prefix.covers(announcement.prefix)
            and announcement.prefix.prefixlen <= self.max_len
            and self.origin == announcement.origin
        )

    def to_dict(self) -> dict:
        return {
            "prefix": self.prefix.text,
            "max_len": self.max_len,
            "origin": format_asn(self.origin),
        }


@dataclass(frozen=True)
class Announcement:
    prefix: Prefix
    origin: int

    def key(self) -> tuple[str, int]:
        return self.prefix.text, self.origin


class _TrieNode:
    __slots__ = ("children", "rows")

    def __init__(self):
        self.children: dict[int, _TrieNode] = {}
        self.rows: list[int] = []


class AuthorizationTable:
    """Authorization table with a prefix trie for covering-prefix lookup."""

    def __init__(self, rows: Iterable[Authorization] = ()):
        self.rows: list[Authorization] = list(rows)
        self._root = _TrieNode()
        for index, row in enumerate(self.rows):
            node = self._root
            address = row.prefix.address
            for depth in range(row.prefix.prefixlen):
                bit = (address >> (31 - depth)) & 1
                node = node.children.setdefault(bit, _TrieNode())
            node.rows.append(index)

    def __len__(self) -> int:
        return len(self.rows)

    def __iter__(self):
        return iter(self.rows)

    def matching_rows(self, announcement: Announcement) -> list[Authorization]:
        """Rows on the announcement's trie path that actually cover it.

        A row at depth < announcement prefix length was reached by the
        announcement's own bits, so the row's prefix covers the announcement
        (the explicit cover check keeps this honest). Rows deeper than the
        announcement are reached too, but do not cover it and are filtered out.
        """
        found: list[int] = []
        node = self._root
        found.extend(node.rows)  # only a default-route row could live here
        address = announcement.prefix.address
        for depth in range(announcement.prefix.prefixlen):
            bit = (address >> (31 - depth)) & 1
            node = node.children.get(bit)
            if node is None:
                break
            found.extend(node.rows)
        # Table order keeps "which authorization matched" reproducible even
        # when several rows authorize the announcement.
        return [self.rows[i] for i in sorted(found)]

    def evaluate(self, announcement: Announcement) -> tuple[bool, Optional[Authorization]]:
        """Acceptance and the first authorizing row, in table order."""
        for row in self.matching_rows(announcement):
            if row.matches(announcement):
                return True, row
        return False, None

    def to_dicts(self) -> list[dict]:
        return [row.to_dict() for row in self.rows]


def verdict_for(announcement: Announcement, table: AuthorizationTable) -> dict:
    accepted, row = table.evaluate(announcement)
    return {
        "prefix": announcement.prefix.text,
        "origin": format_asn(announcement.origin),
        "accepted": accepted,
        "authorization": row.to_dict() if row else None,
    }


def affected_announcements(
    announcements: Iterable[Announcement],
    active: AuthorizationTable,
    candidate: AuthorizationTable,
) -> list[dict]:
    """Un-withdrawn announcements that flip accepted -> rejected."""
    affected = []
    for announcement in announcements:
        accepted_now, _ = active.evaluate(announcement)
        accepted_next, _ = candidate.evaluate(announcement)
        if accepted_now and not accepted_next:
            affected.append(
                {
                    "prefix": announcement.prefix.text,
                    "origin": format_asn(announcement.origin),
                    "reason": "新表中没有同时覆盖前缀、满足长度上限且起源 AS 匹配的授权",
                }
            )
    return affected


# --------------------------------------------------------------------------
# Request payload parsing
# --------------------------------------------------------------------------


def parse_announcement(payload) -> Announcement:
    if not isinstance(payload, dict):
        raise ValidationError("请求体必须是 JSON 对象")
    return Announcement(
        prefix=parse_prefix(payload.get("prefix")),
        origin=normalize_asn(payload.get("origin")),
    )


def parse_authorization_entry(entry, position: int) -> Authorization:
    if isinstance(entry, (list, tuple)):
        if len(entry) != 3:
            raise ValidationError(f"第 {position} 行应为 [prefix, max_len, origin]")
        entry = {"prefix": entry[0], "max_len": entry[1], "origin": entry[2]}
    if not isinstance(entry, dict):
        raise ValidationError(f"第 {position} 行应为对象")
    prefix = parse_prefix(entry.get("prefix"))
    max_len = parse_max_len(entry.get("max_len", entry.get("maxLength")), prefix)
    origin = normalize_asn(entry.get("origin", entry.get("asn")))
    return Authorization(prefix=prefix, max_len=max_len, origin=origin)


def parse_authorization_list(payload) -> AuthorizationTable:
    if isinstance(payload, dict):
        if "authorizations" not in payload:
            raise ValidationError("JSON 必须包含 authorizations 列表")
        payload = payload["authorizations"]
    if isinstance(payload, str):
        return parse_authorization_text(payload)
    if not isinstance(payload, list):
        raise ValidationError("authorizations 必须是列表")
    rows = [parse_authorization_entry(entry, i) for i, entry in enumerate(payload, 1)]
    return AuthorizationTable(rows)


def parse_authorization_text(text: str) -> AuthorizationTable:
    """Accept JSON, JSON-lines, or ``prefix max_len origin`` per line."""
    stripped = text.strip()
    if not stripped:
        return AuthorizationTable()
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            return parse_authorization_list(json.loads(stripped))
        except json.JSONDecodeError as exc:
            raise ValidationError(f"授权表 JSON 解析失败：{exc}") from exc
    rows = []
    for line_number, line in enumerate(stripped.splitlines(), start=1):
        content = line.split("#", 1)[0].strip()
        if not content:
            continue
        tokens = content.replace(",", " ").split()
        if len(tokens) == 2:
            # '<prefix> <origin>' shorthand: max_len defaults to the prefix
            # length, which authorizes exactly that prefix.
            prefix_text, origin_text = tokens
            max_len_text = None
        elif len(tokens) == 3:
            prefix_text, max_len_text, origin_text = tokens
        else:
            raise ValidationError(
                f"第 {line_number} 行格式应为 '<前缀> <最大长度> <起源AS>'"
            )
        prefix = parse_prefix(prefix_text)
        rows.append(
            Authorization(
                prefix=prefix,
                max_len=parse_max_len(max_len_text, prefix),
                origin=normalize_asn(origin_text),
            )
        )
    return AuthorizationTable(rows)


# --------------------------------------------------------------------------
# In-memory state
# --------------------------------------------------------------------------


SEED_TABLE = [
    Authorization(parse_prefix("10.0.0.0/8"), 16, 65001),
    Authorization(parse_prefix("192.168.0.0/16"), 24, 65002),
    Authorization(parse_prefix("172.16.0.0/12"), 20, 65003),
    Authorization(parse_prefix("203.0.113.0/24"), 24, 65010),
]


class Store:
    def __init__(self, seed: Iterable[Authorization] = SEED_TABLE):
        self.lock = threading.RLock()
        self.table = AuthorizationTable(seed)
        self.announcements: list[Announcement] = []
        self.candidate: Optional[AuthorizationTable] = None
        self.candidate_text: Optional[str] = None
        self.last_preflight: Optional[dict] = None
        self.published_at: Optional[str] = None
        self.revision = 1
        # Bumped whenever the un-withdrawn working set changes; a check stores
        # the value it saw so the UI can flag itself stale after add/withdraw.
        self.working_set_revision = 0

    def change_working_set(self) -> None:
        self.working_set_revision += 1
        self.revision += 1


store = Store()


def timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def check_result(
    store_ref: Store, affected: list[dict], kind: str, candidate_rows: Optional[int] = None
) -> dict:
    candidate = store_ref.candidate
    rows = candidate_rows if candidate_rows is not None else (len(candidate) if candidate else 0)
    return {
        "kind": kind,  # "preflight" or "publish"
        "ok": not affected,
        "affected": affected,
        "count": len(affected),
        "announcement_count": len(store_ref.announcements),
        "candidate_rows": rows,
        "active_rows": len(store_ref.table),
        "checked_at": timestamp(),
        # The working-set generation this check observed. When it differs from
        # the store's current generation, later add/withdraw calls have made the
        # result stale; publishing always recomputes regardless.
        "working_set_revision": store_ref.working_set_revision,
    }


@app.before_request
def _bind_store():
    g.store = store


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/healthz")
def healthz():
    return jsonify({"status": "ok"})


@app.get("/api/state")
def api_state():
    with g.store.lock:
        candidate = g.store.candidate
        return jsonify(
            {
                "revision": g.store.revision,
                "table": g.store.table.to_dicts(),
                "announcements": [
                    verdict_for(a, g.store.table) for a in g.store.announcements
                ],
                "candidate": {
                    "active": candidate is not None,
                    "rows": candidate.to_dicts() if candidate is not None else None,
                    "text": g.store.candidate_text,
                },
                "last_preflight": g.store.last_preflight,
                "working_set_revision": g.store.working_set_revision,
                "published_at": g.store.published_at,
            }
        )


@app.post("/api/announcements")
def api_announce():
    payload = request.get_json(silent=True)
    try:
        announcement = parse_announcement(payload)
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    with g.store.lock:
        if any(existing.key() == announcement.key() for existing in g.store.announcements):
            return jsonify({"error": "该前缀与起源 AS 的通告已在工作集中"}), 409
        verdict = verdict_for(announcement, g.store.table)
        g.store.announcements.append(announcement)
        g.store.change_working_set()
        return (
            jsonify(
                {
                    "announcement": verdict,
                    "warning": None
                    if verdict["accepted"]
                    else "通告已录入，但当前生效表判定为拒收",
                    "revision": g.store.revision,
                }
            ),
            201,
        )


@app.delete("/api/announcements")
def api_withdraw():
    payload = request.get_json(silent=True)
    try:
        prefix = parse_prefix((payload or {}).get("prefix"))
        origin = normalize_asn((payload or {}).get("origin"))
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    with g.store.lock:
        for index, item in enumerate(g.store.announcements):
            if item.prefix == prefix and item.origin == origin:
                del g.store.announcements[index]
                g.store.change_working_set()
                return jsonify(
                    {
                        "withdrawn": {
                            "prefix": prefix.text,
                            "origin": format_asn(origin),
                        }
                    }
                )
        return jsonify({"error": "没有匹配的未撤回通告"}), 404


@app.post("/api/candidate")
def api_candidate():
    """Stage a candidate table; the active table is untouched."""
    payload = request.get_json(silent=True) if request.is_json else None
    raw_text: Optional[str] = None
    if isinstance(payload, dict) and isinstance(payload.get("authorizations"), str):
        raw_text = payload["authorizations"]
    elif not request.is_json:
        raw_text = request.form.get("authorizations")
    try:
        if raw_text is not None:
            candidate = parse_authorization_text(raw_text)
        else:
            candidate = parse_authorization_list(payload)
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    if raw_text is None:
        raw_text = json.dumps(candidate.to_dicts(), ensure_ascii=False, indent=2)
    with g.store.lock:
        g.store.candidate = candidate
        g.store.candidate_text = raw_text
        g.store.last_preflight = None
        g.store.revision += 1
        return jsonify(
            {
                "candidate": {
                    "active": True,
                    "rows": candidate.to_dicts(),
                    "text": raw_text,
                },
                "revision": g.store.revision,
            }
        )


@app.delete("/api/candidate")
def api_candidate_clear():
    with g.store.lock:
        g.store.candidate = None
        g.store.candidate_text = None
        g.store.last_preflight = None
        g.store.revision += 1
        return jsonify({"candidate": {"active": False, "rows": None, "text": None}})


@app.post("/api/preflight")
def api_preflight():
    """Read-only comparison of un-withdrawn announcements against candidate."""
    with g.store.lock:
        if g.store.candidate is None:
            return jsonify({"error": "请先提交新版授权表"}), 409
        affected = affected_announcements(
            g.store.announcements, g.store.table, g.store.candidate
        )
        result = check_result(g.store, affected, "preflight")
        g.store.last_preflight = result
        g.store.revision += 1
        return jsonify({"preflight": result})


@app.post("/api/publish")
def api_publish():
    """Switch the whole table only when no un-withdrawn announcement regresses."""
    with g.store.lock:
        if g.store.candidate is None:
            return jsonify({"error": "请先提交新版授权表"}), 409
        affected = affected_announcements(
            g.store.announcements, g.store.table, g.store.candidate
        )
        # Publishing re-checks from the live working set; a stale preflight can
        # neither force nor clear the gate.
        if affected:
            result = check_result(g.store, affected, "publish")
            g.store.last_preflight = result
            g.store.revision += 1
            return (
                jsonify(
                    {
                        "published": False,
                        "message": "有未撤回通告会由放行转拒收，拒绝发布；旧表继续生效",
                        "preflight": result,
                        "revision": g.store.revision,
                    }
                ),
                409,
            )
        previous_rows = len(g.store.table)
        adopted = g.store.candidate
        g.store.table = adopted
        g.store.candidate = None
        g.store.candidate_text = None
        g.store.published_at = timestamp()
        g.store.last_preflight = check_result(g.store, [], "publish", len(adopted))
        g.store.last_preflight["checked_at"] = g.store.published_at
        g.store.revision += 1
        return jsonify(
            {
                "published": True,
                "ok": True,
                "affected": [],
                "previous_rows": previous_rows,
                "active_rows": len(g.store.table),
                "candidate_rows": len(adopted),
                "announcement_count": len(g.store.announcements),
                "checked_at": g.store.published_at,
                "published_at": g.store.published_at,
                "table": g.store.table.to_dicts(),
                "announcements": [
                    verdict_for(a, g.store.table) for a in g.store.announcements
                ],
                "revision": g.store.revision,
            }
        )


if __name__ == "__main__":
    app.run(
        host=os.environ.get("HOST", "0.0.0.0"),
        port=int(os.environ.get("PORT", "5000")),
        debug=False,
    )
