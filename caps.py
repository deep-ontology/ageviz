#!/usr/bin/env python3
"""DAT-625: server-enforced result caps — the single source of truth.

Every query path (Cypher, raw SQL, graph listing, and any future hybrid
mode) must go through these numbers; nothing else in the codebase may
hard-code a limit.  The caps are surfaced to clients via GET /api/meta so
the frontend can render "showing N of M" banners instead of guessing.
"""

import re

# Rows a query returns when the user did not ask for a specific limit.
DEFAULT_ROW_LIMIT = 200
# Hard ceiling on rows returned by ANY query path, no matter what the
# user's query says.  Enforced twice: in the Cypher LIMIT clause rewrite
# and again on the fetched rows (raw SQL cannot be rewritten safely).
MAX_ROW_LIMIT = 1000
# Distinct nodes / edges the frontend will draw from one result set.
GRAPH_NODE_CAP = 500
GRAPH_EDGE_CAP = 500

_LIMIT_NUM = re.compile(r"\s*(\d+)")


def clamp_row_limit(requested, default=DEFAULT_ROW_LIMIT, maximum=MAX_ROW_LIMIT):
    """Return a row count clamped to [0, maximum]; None/garbage -> default."""
    if requested is None:
        return default
    try:
        n = int(requested)
    except (TypeError, ValueError):
        return default
    if n < 0:
        return default
    return min(n, maximum)


def clamp_cypher_limit_tail(tail):
    """Clamp the final LIMIT clause of a parsed Cypher tail.

    ``tail`` is the alternating [keyword, text, ...] list produced by
    app.parse_return.  Returns (tail, limit) where ``limit`` is the LIMIT
    value now expressed by the tail: the user's value clamped to
    MAX_ROW_LIMIT, or DEFAULT_ROW_LIMIT appended when no LIMIT was given.
    """
    idx = None
    for i in range(0, len(tail), 2):
        if re.fullmatch(r"LIMIT", str(tail[i]), re.I):
            idx = i
    if idx is None:
        # " LIMIT": the leading space is required — _assemble concatenates the
        # segments directly, and without it `RETURN n` becomes `RETURN nLIMIT 200`.
        return list(tail) + [" LIMIT", " %d" % DEFAULT_ROW_LIMIT], DEFAULT_ROW_LIMIT
    m = _LIMIT_NUM.match(str(tail[idx + 1]))
    n = int(m.group(1)) if m else DEFAULT_ROW_LIMIT
    if n <= MAX_ROW_LIMIT:
        return list(tail), n
    tail = list(tail)
    tail[idx + 1] = _LIMIT_NUM.sub(" %d" % MAX_ROW_LIMIT, str(tail[idx + 1]), count=1)
    return tail, MAX_ROW_LIMIT


def truncate_rows(rows, maximum=MAX_ROW_LIMIT):
    """Return (kept_rows, total, truncated) for a fetched result set."""
    total = len(rows)
    return list(rows[:maximum]), total, total > maximum


def has_top_level_limit(sql):
    """True if the statement's outermost SELECT ends in a LIMIT clause.

    Quote- and paren-aware: LIMITs inside CTEs / subqueries don't count.
    Used only to decide truncation of the already-fetched rows — raw SQL is
    never rewritten.
    """
    depth, quote = 0, None
    for m in re.finditer(r"'(?:[^']|'')*|--[^\n]*|/\*.*?\*/|\(|\)|\bLIMIT\b", sql, re.S | re.I):
        tok = m.group(0)
        if quote:
            continue
        if tok.startswith("'"):
            quote = tok
            continue
        if tok.startswith("--") or tok.startswith("/*"):
            continue
        if tok == "(":
            depth += 1
        elif tok == ")":
            depth -= 1
        elif depth == 0:
            return True
    return False


def sql_row_cap(sql, default=DEFAULT_ROW_LIMIT, maximum=MAX_ROW_LIMIT):
    """Cap applied to a raw-SQL result set: the user's own top-level LIMIT is
    honoured up to the hard max; without one the default applies."""
    return maximum if has_top_level_limit(sql) else default


def caps_payload():
    """The dict served by GET /api/meta so clients can honour the caps."""
    return {
        "row_limit_default": DEFAULT_ROW_LIMIT,
        "row_limit_max": MAX_ROW_LIMIT,
        "graph_node_cap": GRAPH_NODE_CAP,
        "graph_edge_cap": GRAPH_EDGE_CAP,
    }
