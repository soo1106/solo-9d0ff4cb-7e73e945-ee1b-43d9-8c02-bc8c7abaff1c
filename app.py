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

The page still submits the complete IPv4 authorization table, but staging does
not rebuild a whole prefix index: the candidate's index is derived from the
active table's persistent (path-copied) index by applying only the row-level
difference, so both tables share the lookup data of every untouched prefix.
Indexes that no live table references anymore are reclaimed.
"""

from __future__ import annotations

import ipaddress
import json
import os
import threading
import weakref
from collections import Counter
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


# --------------------------------------------------------------------------
# Shared prefix index
# --------------------------------------------------------------------------

# Every index node registers here on creation.  Nodes form no cycles, so
# CPython refcounting reclaims a node as soon as no live table's index reaches
# it; ``len(_LIVE_INDEX_NODES)`` is therefore the current footprint of all
# prefix indexes (active table plus staged candidate, if any).
_LIVE_INDEX_NODES: "weakref.WeakSet[_IndexNode]" = weakref.WeakSet()


class _IndexNode:
    """Immutable node of the bitwise IPv4 prefix trie shared between tables.

    ``children`` maps the next address bit (0/1) to child nodes; ``entries``
    holds the authorizations whose prefix ends exactly at this node.  Nodes
    are never mutated in place: inserts and removals copy only the nodes on
    the affected path (at most 32 for IPv4) and reference every other
    subtree, so two tables differing in a few rows share the lookup data of
    all untouched prefixes.
    """

    __slots__ = ("children", "entries", "__weakref__")

    def __init__(self, children=None, entries=()):
        self.children: dict[int, "_IndexNode"] = (
            children if children is not None else {}
        )
        self.entries: tuple[Authorization, ...] = tuple(entries)
        _LIVE_INDEX_NODES.add(self)


def _bit(address: int, depth: int) -> int:
    return (address >> (31 - depth)) & 1


def _node_insert(
    node: Optional[_IndexNode],
    address: int,
    depth: int,
    prefixlen: int,
    auth: Authorization,
) -> _IndexNode:
    """Return a new node with ``auth`` added; untouched subtrees are shared."""
    if depth == prefixlen:
        children = dict(node.children) if node else {}
        entries = node.entries if node else ()
        return _IndexNode(children, entries + (auth,))
    bit = _bit(address, depth)
    children = dict(node.children) if node else {}
    children[bit] = _node_insert(children.get(bit), address, depth + 1, prefixlen, auth)
    return _IndexNode(children, node.entries if node else ())


def _node_remove(
    node: Optional[_IndexNode],
    address: int,
    depth: int,
    prefixlen: int,
    auth: Authorization,
) -> Optional[_IndexNode]:
    """Return a new node with one occurrence of ``auth`` removed.

    Nodes left without entries or children are pruned (``None``), which keeps
    the trie compact and lets superseded indexes be reclaimed.
    """
    if node is None:
        return None
    if depth == prefixlen:
        entries = list(node.entries)
        try:
            entries.remove(auth)
        except ValueError:
            return node
        if not entries and not node.children:
            return None
        return _IndexNode(dict(node.children), tuple(entries))
    bit = _bit(address, depth)
    child = node.children.get(bit)
    new_child = _node_remove(child, address, depth + 1, prefixlen, auth)
    if new_child is child:
        return node
    children = dict(node.children)
    if new_child is None:
        children.pop(bit, None)
    else:
        children[bit] = new_child
    if not children and not node.entries:
        return None
    return _IndexNode(children, node.entries)


class SharedPrefixIndex:
    """An immutable prefix index; updates return new indexes that share nodes."""

    __slots__ = ("root", "size")

    def __init__(self, root: Optional[_IndexNode] = None, size: int = 0):
        self.root = root
        self.size = size

    def insert(self, auth: Authorization) -> "SharedPrefixIndex":
        prefix = auth.prefix
        return SharedPrefixIndex(
            _node_insert(self.root, prefix.address, 0, prefix.prefixlen, auth),
            self.size + 1,
        )

    def remove(self, auth: Authorization) -> "SharedPrefixIndex":
        prefix = auth.prefix
        return SharedPrefixIndex(
            _node_remove(self.root, prefix.address, 0, prefix.prefixlen, auth),
            max(0, self.size - 1),
        )

    def covering(self, announcement: Announcement):
        """Yield every indexed authorization whose prefix covers the announcement.

        A node reached at depth <= the announcement's prefix length was
        reached by the announcement's own bits, so its entries' prefixes all
        cover the announcement.  More-specific rows are never visited.
        """
        node = self.root
        if node is None:
            return
        yield from node.entries  # default-route rows live at the root
        address = announcement.prefix.address
        for depth in range(announcement.prefix.prefixlen):
            node = node.children.get(_bit(address, depth))
            if node is None:
                break
            yield from node.entries


def _iter_nodes(root: Optional[_IndexNode]):
    """Yield each node reachable from ``root`` once (identity-based)."""
    seen: set[int] = set()
    stack = [root] if root is not None else []
    while stack:
        node = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        yield node
        stack.extend(node.children.values())


def index_stats(
    active: "AuthorizationTable", candidate: Optional["AuthorizationTable"]
) -> dict:
    """Node counts behind the active/candidate tables, for the status page.

    ``shared_nodes`` counts nodes that are literally the same objects in both
    indexes — the lookup data the candidate reused instead of rebuilding.
    ``live_nodes`` is the process-wide count of index nodes still referenced;
    it drops again once a replaced or cleared candidate (or a superseded
    active table) was the last referrer of its private nodes.
    """
    active_ids = {id(node) for node in _iter_nodes(active._index.root)}
    stats = {
        "active_nodes": len(active_ids),
        "candidate_nodes": None,
        "shared_nodes": None,
        "live_nodes": len(_LIVE_INDEX_NODES),
    }
    if candidate is not None:
        candidate_nodes = list(_iter_nodes(candidate._index.root))
        stats["candidate_nodes"] = len(candidate_nodes)
        stats["shared_nodes"] = sum(
            1 for node in candidate_nodes if id(node) in active_ids
        )
    return stats


class AuthorizationTable:
    """Authorization table plus its share of the persistent prefix index.

    With ``base`` set, the index is derived from the base table's index by
    applying only the row-level difference (as a multiset), so prefixes that
    did not change keep sharing their lookup data instead of being
    re-indexed.  Row *order* stays per-table: each table records its own row
    positions and takes its first matching authorization in its own order,
    even when the underlying index nodes are shared with another table.
    """

    def __init__(
        self,
        rows: Iterable[Authorization] = (),
        base: Optional["AuthorizationTable"] = None,
    ):
        self.rows: list[Authorization] = list(rows)
        # Row content -> positions in this table, in row order.  Evaluation
        # reports the first matching row of *this* table even when the index
        # is shared with a table that orders the same rows differently.
        self._positions: dict[Authorization, list[int]] = {}
        for position, row in enumerate(self.rows):
            self._positions.setdefault(row, []).append(position)
        if base is None:
            index = SharedPrefixIndex()
            for row in self.rows:
                index = index.insert(row)
        else:
            index = base._index
            for row, count in (Counter(base.rows) - Counter(self.rows)).items():
                for _ in range(count):
                    index = index.remove(row)
            for row, count in (Counter(self.rows) - Counter(base.rows)).items():
                for _ in range(count):
                    index = index.insert(row)
        self._index = index

    def __len__(self) -> int:
        return len(self.rows)

    def __iter__(self):
        return iter(self.rows)

    def matching_rows(self, announcement: Announcement) -> list[Authorization]:
        """Rows covering the announcement, in this table's own row order."""
        seen: set[Authorization] = set()
        positions: list[int] = []
        for row in self._index.covering(announcement):
            if row in seen:
                continue
            seen.add(row)
            positions.extend(self._positions[row])
        # Table order keeps "which authorization matched" reproducible even
        # when several rows authorize the announcement.
        return [self.rows[i] for i in sorted(positions)]

    def evaluate(self, announcement: Announcement) -> tuple[bool, Optional[Authorization]]:
        """Acceptance and the first authorizing row, in this table's row order."""
        best_position: Optional[int] = None
        best_row: Optional[Authorization] = None
        for row in self._index.covering(announcement):
            if not row.matches(announcement):
                continue
            position = self._positions[row][0]
            if best_position is None or position < best_position:
                best_position, best_row = position, row
        return best_row is not None, best_row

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


def parse_authorization_list(
    payload, base: Optional[AuthorizationTable] = None
) -> AuthorizationTable:
    if isinstance(payload, dict):
        if "authorizations" not in payload:
            raise ValidationError("JSON 必须包含 authorizations 列表")
        payload = payload["authorizations"]
    if isinstance(payload, str):
        return parse_authorization_text(payload, base=base)
    if not isinstance(payload, list):
        raise ValidationError("authorizations 必须是列表")
    rows = [parse_authorization_entry(entry, i) for i, entry in enumerate(payload, 1)]
    return AuthorizationTable(rows, base=base)


def parse_authorization_text(
    text: str, base: Optional[AuthorizationTable] = None
) -> AuthorizationTable:
    """Accept JSON, JSON-lines, or ``prefix max_len origin`` per line."""
    stripped = text.strip()
    if not stripped:
        return AuthorizationTable(base=base)
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            return parse_authorization_list(json.loads(stripped), base=base)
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
    return AuthorizationTable(rows, base=base)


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
                "index": index_stats(g.store.table, candidate),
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
    """Stage a candidate table; the active table is untouched.

    The page submits the complete table; the candidate's prefix index is
    derived from the active table's index under the lock, so only rows that
    actually differ get (re)indexed and untouched prefixes keep sharing
    their lookup data.  An invalid candidate changes nothing.
    """
    payload = request.get_json(silent=True) if request.is_json else None
    raw_text: Optional[str] = None
    if isinstance(payload, dict) and isinstance(payload.get("authorizations"), str):
        raw_text = payload["authorizations"]
    elif not request.is_json:
        raw_text = request.form.get("authorizations")
    with g.store.lock:
        try:
            if raw_text is not None:
                candidate = parse_authorization_text(raw_text, base=g.store.table)
            else:
                candidate = parse_authorization_list(payload, base=g.store.table)
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400
        if raw_text is None:
            raw_text = json.dumps(candidate.to_dicts(), ensure_ascii=False, indent=2)
        # Replacing a staged candidate drops the only reference to its index;
        # nodes it did not share with the active table are reclaimed.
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
                "index": index_stats(g.store.table, candidate),
                "revision": g.store.revision,
            }
        )


@app.delete("/api/candidate")
def api_candidate_clear():
    with g.store.lock:
        # Dropping the staged table releases its private index nodes.
        g.store.candidate = None
        g.store.candidate_text = None
        g.store.last_preflight = None
        g.store.revision += 1
        return jsonify(
            {
                "candidate": {"active": False, "rows": None, "text": None},
                "index": index_stats(g.store.table, None),
            }
        )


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
        previous = g.store.table
        adopted = g.store.candidate
        # The candidate's index was derived from the current table's index at
        # staging time, so publishing only re-labels it: nothing is
        # re-indexed, and the nodes private to the superseded table become
        # reclaimable as soon as this request drops the old reference.
        shared_with_previous = index_stats(previous, adopted)["shared_nodes"]
        g.store.table = adopted
        g.store.candidate = None
        g.store.candidate_text = None
        g.store.published_at = timestamp()
        g.store.last_preflight = check_result(g.store, [], "publish", len(adopted))
        g.store.last_preflight["checked_at"] = g.store.published_at
        g.store.last_preflight["index_shared_with_previous"] = shared_with_previous
        g.store.revision += 1
        return jsonify(
            {
                "published": True,
                "ok": True,
                "affected": [],
                "previous_rows": len(previous),
                "active_rows": len(g.store.table),
                "candidate_rows": len(adopted),
                "announcement_count": len(g.store.announcements),
                "checked_at": g.store.published_at,
                "published_at": g.store.published_at,
                "index": {
                    **index_stats(g.store.table, None),
                    "shared_with_previous": shared_with_previous,
                },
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
