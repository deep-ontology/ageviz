#!/usr/bin/env python3
"""AGEViz — a working graph viewer for Apache AGE.

Single-file backend: session-backed connections, auto-wraps plain Cypher so the
user never writes the SELECT ... FROM cypher(...) AS (...) boilerplate, parses
agtype into JSON, and serves a self-contained frontend (no CDN, no build step).
"""

import json
import os
import re
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.request
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

import psycopg2

import caps
import ontology

HERE = os.path.dirname(os.path.abspath(__file__))
SESSIONS = {}
LOCK = threading.Lock()
IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# --- login / session auth (DAT-622) -----------------------------------------
AUTH_SESSIONS = {}  # auth sid -> {"user": str, "expires": unix ts}
LOGIN_FAILS = {}  # lowercase username -> {"fails": n, "locked_until": ts}
SESSION_COOKIE = "agev_sid"  # DB-connection session cookie (pre-existing)
AUTH_COOKIE = "agev_auth"  # login session cookie (HttpOnly, server-side)
USERS_FILE = os.environ.get("AGEV_USERS_FILE", "")  # path to JSON users file (a secret)

# Auth is optional. Default = enabled iff AGEV_USERS_FILE
# is set (back-compat with the fail-closed login). Set AGEV_AUTH_ENABLED=0
# for an open viewer (no login, no user/pass).
_auth_env = os.environ.get("AGEV_AUTH_ENABLED", "").strip().lower()
if _auth_env in ("0", "false"):
    AUTH_ENABLED = False
elif _auth_env in ("1", "true"):
    AUTH_ENABLED = True
else:
    AUTH_ENABLED = bool(USERS_FILE)
SESSION_TTL = int(os.environ.get("AGEV_SESSION_TTL", "28800"))  # 8h
LOGIN_MAX_FAILS = 5
LOGIN_BACKOFF_BASE = 30  # seconds; first lockout window, doubles per extra failure
LOGIN_BACKOFF_CAP = 900  # seconds


class _BodyTooLarge(Exception):
    """Content-Length over MAX_BODY: answered 413 without reading the socket."""


class _BadLength(Exception):
    """Unparseable or negative Content-Length (DAT-525 r2, B4): answered 400
    with the connection closed (framing untrustworthy)."""


def _strict_cl(headers):
    """Content-Length, strictly (DAT-525 r3): exactly ONE header, digits
    only.  Bare int() also accepts '+5', '1_0' and '0x2'-adjacent forms and
    silently takes the first of duplicate headers — both desync a proxy's
    framing from ours.  Returns None when untrustworthy, 0 when absent.
    Falls back to .get() for the bare-handler test stub (no get_all)."""
    get_all = getattr(headers, "get_all", None)
    vals = get_all("Content-Length") if get_all is not None else None
    if vals is None:
        raw = headers.get("Content-Length")
        if raw is None:
            return 0
        vals = [raw]
    if len(vals) != 1:
        return None
    raw = str(vals[0]).strip()
    # DAT-525 r4 (cursor r3 note 1): cap at 19 digits — int() on a huge digit
    # string raises ValueError on Python builds with the integer-digit limit,
    # which would crash _framing_ok/_send into a dropped connection instead
    # of a clean 400.  19 digits already far exceeds any real body size.
    if not re.fullmatch(r"[0-9]{1,19}", raw):
        return None
    return int(raw)


# --- request hardening (DAT-525) ---------------------------------------------
# CSRF: double-submit token. The cookie is issued on the entry GETs (/, /login),
# read by the frontend (not HttpOnly) and echoed in the X-CSRF-Token header of
# every state-changing request. SameSite=Lax already blocks cross-site POST
# cookies in modern browsers; this token is the defence for the clients that
# don't honour it.
CSRF_COOKIE = "agev_csrf"
# Per-IP fixed-window limiter on state-changing requests (POST/DELETE).
RATE_LIMIT = int(os.environ.get("AGEV_RATE_LIMIT", "120"))  # requests per window
RATE_WINDOW = 60.0  # seconds
RATE_BUCKETS = {}  # ip -> [window_start, count]
# Hard cap on the bucket map itself (DAT-525 r2, note B): stale buckets are
# pruned at the limit, and beyond that the oldest-inserted bucket is evicted,
# so a flood of distinct IPs cannot grow the map without bound.
RATE_BUCKET_CAP = 4096
# Request-body cap: /api/query etc. parse JSON bodies; reject oversized ones
# before reading the socket.
MAX_BODY = int(os.environ.get("AGEV_MAX_BODY", str(1 << 20)))  # 1 MiB
# Optional query allowlist hook (DAT-525): when AGEV_QUERY_ALLOWLIST is set,
# its regex must match the submitted query or the query is rejected before it
# reaches the database. Unset (default): everything passes the read-only guard.
QUERY_ALLOWLIST_RE = None
_qa = os.environ.get("AGEV_QUERY_ALLOWLIST", "").strip()
if _qa:
    QUERY_ALLOWLIST_RE = re.compile(_qa)

SERVER_CONN = {
    "host": os.environ.get("AGEV_HOST", ""),
    "port": int(os.environ.get("AGEV_PORT", "5432") or 5432),
    "database": os.environ.get("AGEV_DB", ""),
    "user": os.environ.get("AGEV_USER", ""),
    "password": os.environ.get("AGEV_PASSWORD", ""),
    "graph": os.environ.get("AGEV_GRAPH", ""),
}
AUTO_CONNECT = bool(SERVER_CONN["host"] and SERVER_CONN["user"])
APP_VERSION = os.environ.get("AGEVIZ_VERSION", "dev")
STARTED_AT = time.time()

# --- saved-connection vault (DAT-623) -----------------------------------------
# pgAdmin-style saved servers stored in ONE JSON vault file whose ENTIRE
# contents are encrypted at rest with Fernet.  The path comes from
# AGEV_VAULT_FILE, the 32-byte urlsafe-base64 key from AGEV_VAULT_KEY
# (generate one: python3 -c "from cryptography.fernet import Fernet; \
#  print(Fernet.generate_key().decode())").  No plaintext profile — above all
# no password — is ever written to disk; with AGEV_VAULT_FILE or AGEV_VAULT_KEY
# unset the feature is disabled entirely and the UI hides the sidebar.
# The vault is NOT keyed by login user: AGEViz runs open-access (DAT-622 auth
# is optional), so every profile lives in one shared namespace under the
# "default" key: {"default": {"<server name>": profile}}.
VAULT_FILE = os.environ.get("AGEV_VAULT_FILE", "")
VAULT_KEY = os.environ.get("AGEV_VAULT_KEY", "")
VAULT_NAME_RE = re.compile(r"^[\w][\w .-]{0,63}$")  # URL-path-safe server name
VAULT_FIELDS = ("name", "host", "port", "database", "graph", "user", "notes")
VAULT_NAMESPACE = "default"
VAULT_SUB_RE = re.compile(r"^/api/connections/([^/]+)/(test|connect)$")
VAULT_DEL_RE = re.compile(r"^/api/connections/([^/]+)$")


def _fernet():
    from cryptography.fernet import Fernet

    return Fernet(VAULT_KEY.encode("ascii"))


def vault_available():
    """Feature gate: needs both a vault path and a usable Fernet key."""
    if not VAULT_FILE or not VAULT_KEY:
        return False
    try:
        _fernet()
        return True
    except Exception:
        return False


def vault_read():
    """Decrypt + parse the vault file; {} when it does not exist yet.

    Any other failure (bad key, corrupted file) raises — callers fail closed.
    """
    try:
        with open(VAULT_FILE, "rb") as f:
            token = f.read().strip()
    except FileNotFoundError:
        return {}
    if not token:
        return {}
    data = json.loads(_fernet().decrypt(token).decode("utf-8"))
    return data if isinstance(data, dict) else {}


def vault_write(data):
    """Encrypt the whole vault document and atomically replace the file.

    Atomic rename so a crash mid-write can never leave a half-written vault;
    the file is chmod 600 as defence in depth (it is ciphertext anyway).
    """
    token = _fernet().encrypt(json.dumps(data, sort_keys=True).encode("utf-8"))
    tmp = VAULT_FILE + ".tmp"
    with open(tmp, "wb") as f:
        f.write(token)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, VAULT_FILE)


def _vault_servers(data):
    """The shared server namespace: {name: profile} (open access — no user keying)."""
    return data.setdefault(VAULT_NAMESPACE, {})


def _vault_profile(body, existing=None):
    """Validate a save request into a profile dict (password stored encrypted).

    Password rules: save_password=False drops any stored password; a non-empty
    password (re)sets it; an empty password on update keeps the stored one.
    """
    existing = existing or {}
    name = str(body.get("name") or existing.get("name") or "").strip()
    if not VAULT_NAME_RE.match(name):
        raise ValueError("invalid server name (letters, digits, space, ., -, _; max 64)")
    try:
        port = int(body.get("port", existing.get("port")) or 5432)
    except (TypeError, ValueError):
        raise ValueError("port must be an integer")
    password = str(body.get("password") or "")
    if body.get("save_password") is False:
        pw = ""
    elif password:
        pw = _fernet().encrypt(password.encode("utf-8")).decode("ascii")
    else:
        pw = existing.get("password", "")
    return {
        "name": name,
        "host": str(body.get("host") or "").strip(),
        "port": port,
        "database": str(body.get("database") or "").strip(),
        "graph": str(body.get("graph") or "").strip(),
        "user": str(body.get("user") or "").strip(),
        "password": pw,
        "notes": str(body.get("notes") or "").strip(),
    }


def _vault_password(prof):
    """Decrypt a profile's password; empty profiles yield \"\"."""
    token = prof.get("password") or ""
    if not token:
        return ""
    return _fernet().decrypt(token.encode("ascii")).decode("utf-8")


# --- vision colour advisor (DAT-626) ----------------------------------------
# Server-configured OpenAI-compatible endpoint; the feature is hidden until
# both URL and model are set (the key is optional — local servers often
# don't need one).  This is pure presentation advice: the luminance-based
# default label colouring never depends on it.
def vision_cfg():
    return {
        "url": os.environ.get("AGEVIZ_VISION_URL", "").rstrip("/"),
        "key": os.environ.get("AGEVIZ_VISION_KEY", ""),
        "model": os.environ.get("AGEVIZ_VISION_MODEL", ""),
    }


def vision_available():
    cfg = vision_cfg()
    return bool(cfg["url"] and cfg["model"])


MAX_ADVICE_LABELS = 64
HEX6 = re.compile(r"^#[0-9a-fA-F]{6}$")


def normalise_hex(value):
    """Return the value as a usable #rrggbb colour, else None."""
    s = str(value or "").strip().lower()
    if not HEX6.fullmatch(s):
        return None
    r, g, b = (int(s[i : i + 2], 16) for i in (1, 3, 5))
    if r == g == b == 0 or r == g == b == 255:  # pure black/white are useless fills
        return None
    return s


def _parse_vision_json(content):
    """Pull the first JSON object out of a model reply (handles ``` fences)."""
    s = re.sub(r"```(?:json)?", "", str(content or ""))
    start, end = s.find("{"), s.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("no JSON object in vision reply")
    return json.loads(s[start : end + 1])


def _vision_chat(messages, timeout=30):
    """POST an OpenAI-compatible /chat/completions request, return the parsed body."""
    cfg = vision_cfg()
    req = urllib.request.Request(
        cfg["url"] + "/chat/completions",
        data=json.dumps({"model": cfg["model"], "messages": messages, "temperature": 0.2}).encode(),
        headers={"Content-Type": "application/json"},
    )
    if cfg["key"]:
        req.add_header("Authorization", "Bearer " + cfg["key"])
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def _colour_prompt(labels):
    listing = "\n".join(
        f"- {it['label']!r}: {it.get('count', '?')} nodes, currently {it.get('current') or 'auto'}"
        for it in labels
    )
    return (
        "You are a data-visualisation colour consultant for a dark-themed graph viewer "
        "(canvas background #0f1620, node label text is dark #0b1119 on light fills and "
        "light #dfe9f5 on dark fills).\n"
        "The graph currently shows these node labels:\n" + listing + "\n"
        "Assign each label a distinct, easily tellable-apart fill colour as #rrggbb. "
        "Rules: keep at least 4.5:1 WCAG contrast with the chosen label text colour; "
        "spread hues around the wheel; avoid pure black/white and colours too close to the "
        "background; give the highest-count labels the most comfortable colours.\n"
        'Reply with ONLY this JSON: {"colors": {"<label>": "#rrggbb", ...}}'
    )


# --- AI query helper (DAT-635) ------------------------------------------------
# Server-configured OpenAI-compatible chat endpoint (AGEVIZ_AI_KEY,
# AGEVIZ_AI_BASE_URL, AGEVIZ_AI_MODEL).  Enabled iff key AND model are set;
# the base URL defaults to the public OpenAI API.  The helper turns a
# plain-language ask into a Cypher (or SQL) suggestion.  It never runs
# anything, never sees row data — only schema facts (graph name, label and
# edge-type lists with element counts) go into the prompt — and the key,
# base URL and model are never logged and never echoed back to the client.
def ai_cfg():
    return {
        "key": os.environ.get("AGEVIZ_AI_KEY", ""),
        "base_url": os.environ.get("AGEVIZ_AI_BASE_URL", "https://api.openai.com/v1").rstrip("/"),
        "model": os.environ.get("AGEVIZ_AI_MODEL", ""),
    }


def ai_available():
    cfg = ai_cfg()
    return bool(cfg["key"] and cfg["model"])


AI_TIMEOUT = 30  # seconds; headroom for reasoning models (DAT-741); never hangs the UI
AI_MAX_SCHEMA_ENTRIES = 64
AI_MAX_ASK = 2000
# DAT-741: reasoning models (e.g. glm-5.3-flash) spend 10-15s+ thinking before a
# query reply and blew the old 15s timeout. Ask for non-thinking mode by default;
# set AGEVIZ_AI_THINKING=on to let the model reason fully. A model that rejects
# the field is retried without it (see _ai_chat).
AI_THINKING = os.environ.get("AGEVIZ_AI_THINKING", "disabled").strip().lower()

# DAT-746: schema ontology derived from the live PostgreSQL/AGE catalog (see
# ontology.py).  The ontology is rebuilt on demand and cached for
# AGEVIZ_ONTOLOGY_TTL seconds (default 300, 0 = rebuild every request);
# /api/ai/ontology?refresh=1 forces a rebuild.  It is keyed by
# (host, database, graph) so two connections never share a schema view.
ONTOLOGY_TTL = max(0, int(os.environ.get("AGEVIZ_ONTOLOGY_TTL", "300") or 0))
ONTOLOGY_CACHE = {}  # (host, database, graph) -> {"ontology": dict, "built_at": epoch}
ONTOLOGY_LOCK = threading.Lock()


def _redact_ai(text):
    """Strip the key / base URL / model out of any error message."""
    cfg = ai_cfg()
    out = str(text or "")
    for secret in (cfg["key"], cfg["base_url"], cfg["model"]):
        if secret:
            out = out.replace(secret, "[redacted]")
    return out


def _ai_chat(messages, timeout=AI_TIMEOUT):
    """POST an OpenAI-compatible /chat/completions request, return the parsed body."""
    cfg = ai_cfg()
    body = {"model": cfg["model"], "messages": messages, "temperature": 0}
    # DAT-741: skip the reasoning phase for this structured query-translation task.
    if AI_THINKING not in ("", "on", "enabled", "default"):
        body["thinking"] = {"type": AI_THINKING}

    def _post(payload):
        req = urllib.request.Request(
            cfg["base_url"] + "/chat/completions",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + cfg["key"]},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))

    try:
        return _post(body)
    except urllib.error.HTTPError as exc:
        # A model that does not accept the thinking field (400) still works without it.
        if exc.code == 400 and "thinking" in body:
            return _post({k: v for k, v in body.items() if k != "thinking"})
        raise


def _strip_query_reply(content):
    """The model must reply with only a query; tolerate markdown fences/whitespace."""
    return re.sub(r"```[a-zA-Z]*", "", str(content or "")).strip()


def _ai_prompt(ask, schema_lines, sql_mode, graph, ontology_lines=None):
    lang = "SQL" if sql_mode else "Cypher"
    ctx = "\n".join(schema_lines) if schema_lines else "(schema unknown — write generic queries)"
    extra = ""
    if sql_mode:
        extra = (
            " The query runs as raw SQL against PostgreSQL with Apache AGE: wrap graph "
            f"queries as SELECT * FROM cypher('{graph or 'graph'}', $$ <Cypher> $$) "
            "AS (a agtype, e agtype, b agtype); you may need SET search_path = ag_catalog, public;"
        )
    onto = ""
    if ontology_lines:
        onto = "\n" + "\n".join(ontology_lines) + "\n"
    return (
        "You are an Apache AGE graph query assistant inside a read-only graph viewer.\n"
        f"The user is querying the graph '{graph or '?'}'.\n"
        "Schema facts (labels, edge types, element counts — the ONLY data you may see):\n"
        + ctx
        + "\n"
        + onto
        + f"Write ONE {lang} query that answers the request. Read-only queries only "
        "(no CREATE/MERGE/SET/DELETE/DROP/INSERT/UPDATE).\n"
        "Reply with ONLY the query — no prose, no markdown fences, no explanation." + extra
    )


def parse_agtype(value):
    """agtype comes back as text: {...}::vertex, [...]::path, bare scalars."""
    if value is None:
        return None
    s = str(value)
    s = re.sub(r"::(vertex|edge|path)\b", "", s)
    s = re.sub(r"::[A-Za-z_][A-Za-z0-9_]*\s*$", "", s)  # ::text, ::numeric, ...
    try:
        return json.loads(s)
    except Exception:
        if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
            return s[1:-1]
        return s


def split_top_level(text, sep=","):
    parts, depth, quote, buf = [], 0, None, []
    escaped = False  # previous char inside a string was a backslash (DAT-719)
    for ch in text:
        if quote:
            buf.append(ch)
            if escaped:
                escaped = False  # escaped char (incl. \\ and \") is literal
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in "'\"`":
            quote = ch
            buf.append(ch)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == sep and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    if "".join(buf).strip():
        parts.append("".join(buf).strip())
    return parts


SIMPLE_EXPR = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")


def substitute_aliases(text, alias_map):
    """Replace whole-word identifiers named in alias_map with their source
    expression.  Quoted strings ('...', "...") and escaped identifiers
    (`...`) are left untouched; complex expressions are parenthesized so a
    multi-word replacement cannot swallow surrounding ORDER BY tokens."""
    if not alias_map:
        return text
    out, i, quote = [], 0, None
    while i < len(text):
        ch = text[i]
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "'\"`":
            quote = ch
            out.append(ch)
            i += 1
            continue
        m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", text[i:])
        if m:
            word = m.group(0)
            if word in alias_map:
                expr = alias_map[word]
                out.append(expr if SIMPLE_EXPR.match(expr) else "(" + expr + ")")
            else:
                out.append(word)
            i += len(word)
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def parse_return(cypher):
    """Split the final RETURN clause into its projection and trailing clauses.

    Returns (column_names, alias->source-expression map, tail segments) where
    the tail alternates keyword ('ORDER BY' / 'SKIP' / 'LIMIT') and text.
    """
    stripped = cypher.strip().rstrip(";")
    matches = [m for m in re.finditer(r"\bRETURN\b", stripped, re.I)]
    if not matches:
        raise ValueError("query has no RETURN clause")
    clause = stripped[matches[-1].end() :]
    pieces = re.split(r"\b(ORDER\s+BY|SKIP|LIMIT)\b", clause, flags=re.I)
    projection = pieces[0]
    tail = pieces[1:]
    items = [i for i in split_top_level(projection) if i]
    if not items:
        raise ValueError("empty RETURN clause")
    names = []
    alias_map = {}
    for i, item in enumerate(items, 1):
        m = re.search(r"\bAS\s+([A-Za-z_][A-Za-z0-9_]*)\s*$", item, re.I)
        if m:
            name = m.group(1)
            expr = item[: m.start()].strip()
            if expr:
                alias_map.setdefault(name, expr)
            names.append(name)
        elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", item):
            names.append(item)
        else:
            names.append(f"col{i}")
    return names, alias_map, tail, stripped


def return_columns(cypher):
    """Count the RETURN projection so we can generate positional agtype columns.

    AGE requires every returned column to be declared; the names are arbitrary,
    only arity matters.  We therefore split the final RETURN clause on top-level
    commas and derive a friendly name per item.
    """
    names, _, _, _ = parse_return(cypher)
    return names


def _split_head(stripped, tail):
    """The part of the query before parse_return's tail segments."""
    return stripped[: len(stripped) - sum(len(seg) for seg in tail)]


def _assemble(head, tail, alias_map):
    """Rebuild query text from head + tail, rewriting ORDER BY aliases back
    to their source expressions.  head must be split from the ORIGINAL tail
    (before any tail rewrite) — the length arithmetic only holds pre-rewrite."""
    out = []
    in_order_by = False
    for seg in tail:
        if in_order_by:
            seg = substitute_aliases(seg, alias_map)
        out.append(seg)
        in_order_by = bool(re.fullmatch(r"ORDER\s+BY", seg, re.I))
    return head + "".join(out)


def build_query(cypher):
    """Return (column_names, cypher_text) ready for the cypher() wrapper.

    AGE resolves ORDER BY names only as variables in scope — never against the
    RETURN projection — so `RETURN count(x) AS cnt ORDER BY cnt` fails with
    'could not find rte for cnt' (apache/age #801, #2388; still broken in
    1.7.0).  We rewrite each alias reference in ORDER BY back to its source
    expression, which AGE accepts.
    """
    names, alias_map, tail, stripped = parse_return(cypher)
    return names, _assemble(_split_head(stripped, tail), tail, alias_map)


def capped_cypher(cypher):
    """DAT-625: build_query + server-enforced row cap on the Cypher path.

    Returns (column_names, cypher_text, limit) where a missing LIMIT gets the
    default and an over-limit LIMIT is clamped (never an error)."""
    names, alias_map, tail, stripped = parse_return(cypher)
    head = _split_head(stripped, tail)
    tail, limit = caps.clamp_cypher_limit_tail(tail)
    return names, _assemble(head, tail, alias_map), limit


# --- read-only query mode (DAT-525) ------------------------------------------
# Four layers keep /api/query from writing:
#   1. the connection itself: connect_db sets default_transaction_read_only=on,
#      so every transaction on this session is read-only at the server — the
#      backstop that catches anything the layers below could miss;
#   2. run_readonly_query wraps every submitted query in BEGIN READ ONLY ...
#      ROLLBACK;
#   3. _query_guard scans the FINAL SQL that will be executed (after the
#      cypher $$ wrapper is applied) with a PostgreSQL-faithful lexer
#      (_scan_sql) and rejects transaction-control and server-side-effect
#      words (COMMIT/ROLLBACK/ABORT/END end it; SET default_transaction_read_
#      only or set_config would flip the session default; COPY ... TO
#      PROGRAM/FILE and lo_import/lo_export are side effects a read-only
#      transaction still permits), calls of those names via "quoted"
#      identifiers, and any statement separator outside a literal or comment
#      (psycopg2 speaks the simple protocol, so a submitted `;` would run a
#      second statement — one request is one statement);
#   4. leading keywords are allowlisted (SELECT/WITH/VALUES/TABLE/SHOW;
#      EXPLAIN [ANALYZE] only over an allowlisted statement) — a viewer has
#      no use for anything else, and DO/COPY/CREATE/INSERT/DROP/GRANT/...
#      never reach a parse.
FORBIDDEN_QWORDS = frozenset(
    {
        "COMMIT",
        "ROLLBACK",
        "ABORT",
        "END",
        "SET_CONFIG",
        "DEFAULT_TRANSACTION_READ_ONLY",
        "COPY",
        "PROGRAM",
        "LO_IMPORT",
        "LO_EXPORT",
        "LO_CREATE",
        "LO_UNLINK",
        # Data-modifying verbs anywhere outside literals/comments: a WITH-led
        # CTE must not smuggle DELETE/UPDATE/INSERT/MERGE past the leading-
        # keyword allowlist (DAT-525 r2 S3). AGE cypher bodies sit inside the
        # dollar-quote literal, so this does not change the cypher-DML residual.
        "INSERT",
        "UPDATE",
        "DELETE",
        "MERGE",
        "TRUNCATE",
        # Non-transactional side effects a read-only txn still permits and
        # ROLLBACK does NOT undo (DAT-525 r2 S2).
        "NEXTVAL",
        "SETVAL",  # sequence state survives rollback
        "PG_TERMINATE_BACKEND",
        "PG_CANCEL_BACKEND",  # kill / cancel other sessions
        "DBLINK",
        "DBLINK_EXEC",  # out-of-DB writes
        "PG_RELOAD_CONF",
        "PG_ROTATE_LOGFILE",  # server-level side effects
        "PG_SLEEP",  # DoS
        # advisory-lock family (session / transaction lock state)
        "PG_ADVISORY_LOCK",
        "PG_ADVISORY_LOCK_SHARED",
        "PG_ADVISORY_UNLOCK",
        "PG_ADVISORY_UNLOCK_SHARED",
        "PG_ADVISORY_UNLOCK_ALL",
        "PG_ADVISORY_XACT_LOCK",
        "PG_ADVISORY_XACT_LOCK_SHARED",
        # DAT-525 r3: the try- variants were missing from the family
        "PG_TRY_ADVISORY_LOCK",
        "PG_TRY_ADVISORY_LOCK_SHARED",
        "PG_TRY_ADVISORY_XACT_LOCK",
        "PG_TRY_ADVISORY_XACT_LOCK_SHARED",
        "PG_SLEEP_FOR",
        "PG_SLEEP_UNTIL",  # DoS variants of pg_sleep
        "PG_NOTIFY",  # function form of NOTIFY
        "DBLINK_CONNECT",
        "DBLINK_SEND_QUERY",
        "DBLINK_CANCEL",  # out-of-DB connection/query control
        # *_to_xml family executes SQL supplied as a literal, hiding any
        # denied call from the word scan (DAT-525 r3)
        "QUERY_TO_XML",
        "QUERY_TO_XMLSCHEMA",
        "QUERY_TO_XML_AND_XMLSCHEMA",
        "DATABASE_TO_XML",
        "DATABASE_TO_XMLSCHEMA",
        "DATABASE_TO_XML_AND_XMLSCHEMA",
        "TABLE_TO_XML",
        "TABLE_TO_XMLSCHEMA",
        "TABLE_TO_XML_AND_XMLSCHEMA",
        "CURSOR_TO_XML",
        "CURSOR_TO_XMLSCHEMA",
        "SCHEMA_TO_XML",
        "SCHEMA_TO_XML_AND_XMLSCHEMA",
        # DAT-525 r4 (cursor r3 blocker 4): ts_stat/ts_rewrite also execute
        # SQL supplied as a literal (live: ts_stat ran pg_reload_conf()).
        # tablefunc's crosstab/connectby likewise take SQL strings.
        "TS_STAT",
        "TS_REWRITE",
        "CROSSTAB",
        "CROSSTAB_HASH",
        "CONNECTBY",
        # DAT-525 r5 (panel r4 S1 named pg_read_file): server file-read /
        # directory-listing family — superuser-only confidentiality reads a
        # read-only txn permits (live @3300eb7: pg_read_file('/etc/hostname')
        # returned the container hostname, pg_ls_dir('.') listed PGDATA).
        # Information disclosure, not a write — denied on the superuser conn.
        "PG_READ_FILE",
        "PG_READ_BINARY_FILE",
        "PG_LS_DIR",
        "PG_STAT_FILE",
        "PG_LS_LOGDIR",
        "PG_LS_WALDIR",
        "PG_LS_TMPDIR",
        "PG_LS_ARCHIVE_STATUSDIR",
        # cursor r5 note 3: same-family variants (PG16+ directory listings;
        # tablefunc crosstab2/3/4 also take SQL text when installed).
        "PG_LS_REPLSLOTDIR",
        "PG_LS_LOGICALSNAPDIR",
        "PG_LS_LOGICALMAPDIR",
        "CROSSTAB2",
        "CROSSTAB3",
        "CROSSTAB4",
        # DAT-525 r4 (cursor r3 note 2): more non-transactional side effects
        # a read-only txn permits and ROLLBACK does not undo.  This list is
        # NOT exhaustive — the durable fix is a non-superuser read role
        # (DAT-727; see SECURITY.md hardening checklist).
        "PG_SWITCH_WAL",
        "PG_CREATE_RESTORE_POINT",
        "PG_PROMOTE",
        "PG_STAT_RESET",
        "PG_STAT_RESET_SHARED",
        "PG_LOGICAL_EMIT_MESSAGE",
        "PG_CREATE_REPLICATION_SLOT",
        "PG_DROP_REPLICATION_SLOT",
        "PG_REPLICATION_SLOT_ADVANCE",
        "PG_LOGICAL_SLOT_GET_CHANGES",
        "DBLINK_CONNECT_U",
        "DBLINK_OPEN",
        "LO_FROM_BYTEA",
        "LO_PUT",
        # async notify / listen (session state, not a read)
        "NOTIFY",
        "LISTEN",
        "UNLISTEN",
    }
)


_READ_KEYWORDS = frozenset({"SELECT", "WITH", "VALUES", "TABLE", "SHOW"})


_WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_$]*")
_DOLLAR_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")
# ASCII-only whitespace: Python's str.isspace() also accepts U+00A0/U+2003/
# U+3000 etc., which PostgreSQL treats as identifier bytes, not separators
# (DAT-525 r4).  Used wherever we skip whitespace between tokens.
_ASCII_WS = " \t\n\r\f\v"

# DAT-525 r3 (note 2, LIVE-confirmed): a cypher RETURN can call side-effect
# SQL functions — pg_catalog.pg_reload_conf() executed on the real AGE
# container.  The cypher body sits inside the dollar-quote literal where
# the SQL word scan cannot see it, so the raw cypher text gets its own
# scan over the FUNCTION-shaped subset of the denylist.  Statement words
# (incl. cypher DML CREATE/SET/DELETE/MERGE) are excluded: they remain the
# documented rollback-contained residual, not this guard's business.
_CYPHER_STMT_WORDS = frozenset(
    {
        "COMMIT",
        "ROLLBACK",
        "ABORT",
        "END",
        "INSERT",
        "UPDATE",
        "DELETE",
        "MERGE",
        "TRUNCATE",
        "COPY",
        "PROGRAM",
        "NOTIFY",
        "LISTEN",
        "UNLISTEN",
        "DEFAULT_TRANSACTION_READ_ONLY",
    }
)
FORBIDDEN_CYPHER_FUNCS = FORBIDDEN_QWORDS - _CYPHER_STMT_WORDS


def _cypher_func_guard(text):
    """Reject side-effect SQL function names anywhere in the cypher body
    (schema-qualified calls included: the function name is its own word).
    Fail-closed: a name inside a cypher string literal is also rejected."""
    for m in _WORD_RE.finditer(text):
        if m.group(0).upper() in FORBIDDEN_CYPHER_FUNCS:
            raise ValueError(f"read-only mode: {m.group(0)} is not allowed in cypher queries")


def _is_escape_string(text, i):
    """True if the quote at i is part of E'...' / U&'...' / U&"..." syntax —
    backslash escapes active.  PostgreSQL's longest-match rule: the E or U&
    must stand alone, not continue a longer identifier (x_E'...' is an
    identifier plus a PLAIN string)."""
    if i == 0:
        return False
    prev = text[i - 1]
    if prev in ("E", "e"):
        before = i - 2
        return before < 0 or not (text[before].isalnum() or text[before] in "_$")
    if prev == "&" and i >= 2 and text[i - 2] in ("U", "u"):
        before = i - 3
        return before < 0 or not (text[before].isalnum() or text[before] in "_$")
    return False


def _skip_ws_comments(text, i):
    """Advance past whitespace, nested /* */ comments and -- line comments
    (which end at \\r or \\n).  Used by the quoted-call check and the
    EXPLAIN option-list scan (DAT-525 r3)."""
    n = len(text)
    while i < n:
        if text[i] in _ASCII_WS:
            i += 1
        elif text.startswith("/*", i):
            depth = 1
            i += 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth += 1
                    i += 2
                elif text.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
        elif text.startswith("--", i):
            e1 = text.find("\n", i)
            e2 = text.find("\r", i)
            ends = [x for x in (e1, e2) if x >= 0]
            i = n if not ends else min(ends) + 1
        else:
            break
    return i


def _scan_sql(text):
    """PostgreSQL-faithful lexing for the read-only guard.

    Returns (words, seps, quoted_calls, tail_dirty, dollar_bodies, quote_bodies):
      words        [(word, at_statement_start)] outside literals/comments
      seps         positions of ';' outside literals/comments
      quoted_calls names of "..." identifiers directly followed by '('
      tail_dirty   a token occurs after the last ';'
      dollar_bodies contents of each $tag$...$tag$ literal (for the cypher
                   side-effect scan when the SQL calls cypher())
      quote_bodies raw contents of each closed '...' / E'...' literal (r5:
                   scanned the same way when the SQL calls cypher() —
                   defense in depth; AGE 1.6.0 itself requires a dollar-quoted
                   cypher body, live-verified in DAT-525 r5)

    Matches PostgreSQL on the forms the reviews missed: plain '...' strings
    (backslash is an ordinary character, '' doubling, but an ODD backslash
    run before the closing quote fails closed — E'' concatenation across a
    newline makes it ambiguous), E'...' (backslash escapes + doubling),
    "..." identifiers, $tag$ dollar quotes (any ASCII tag), -- line comments
    (ending at \\r OR \\n), nested /* */ comments, and $ inside unquoted
    identifiers (`a$$` is one identifier).  Fails closed on forms the
    ASCII-only regexes cannot lex faithfully: U&'...' / U&"..." literals
    (UESCAPE can set any escape character) and non-ASCII characters outside
    literals/comments (é$$ is one identifier, $é$ a valid tag in PostgreSQL).
    """
    words, seps, quoted_calls, dollar_bodies, quote_bodies = [], [], [], [], []
    i, n = 0, len(text)
    stmt_start = True
    depth = 0  # nested /* */ comment depth
    ev_end = 0  # end position of the last real token
    while i < n:
        ch = text[i]
        if depth:
            if text.startswith("/*", i):
                depth += 1
                i += 2
            elif text.startswith("*/", i):
                depth = max(0, depth - 1)
                i += 2
            else:
                i += 1
            continue
        if ch == "/" and text.startswith("/*", i):
            depth = 1
            i += 2
            continue
        if ch == "-" and text.startswith("--", i):
            # PostgreSQL ends a -- comment at \r OR \n (DAT-525 r3 B1a:
            # looking only for \n swallowed a CR-terminated tail whole).
            e1 = text.find("\n", i)
            e2 = text.find("\r", i)
            ends = [x for x in (e1, e2) if x >= 0]
            i = n if not ends else min(ends) + 1
            continue
        if ch in "'\"":
            # DAT-525 r3 (B1b/B2b): U&'...' / U&"..." Unicode-escape literals
            # obey UESCAPE, not backslash — the scanner cannot be faithful
            # to every UESCAPE choice, so fail closed and reject the form.
            if (
                i >= 2
                and text[i - 1] == "&"
                and text[i - 2] in "Uu"
                and (i == 2 or not (text[i - 3].isalnum() or text[i - 3] in "_$"))
            ):
                raise ValueError("read-only mode: U& unicode-escape literals are not allowed")
            escapes = _is_escape_string(text, i)
            j = i + 1
            while j < n:
                c = text[j]
                if escapes and c == "\\":
                    j += 2
                    continue
                if c == ch:
                    if not escapes:
                        # DAT-525 r3 (B1e) / r4: adjacent string constants
                        # across a newline concatenate and E'' escape mode
                        # propagates, so an ODD backslash run before ANY
                        # quote (closing OR doubled) is ambiguous.  Check
                        # parity BEFORE the doubling branch — r3 checked it
                        # only on the close, so '\'' slipped through.
                        k, nb = j - 1, 0
                        while k > i and text[k] == "\\":
                            nb += 1
                            k -= 1
                        if nb % 2:
                            raise ValueError(
                                "read-only mode: ambiguous backslash escape before quote"
                            )
                    if j + 1 < n and text[j + 1] == ch:
                        j += 2
                        continue
                    break
                j += 1
            if ch == '"' and j < n:  # closed quoted identifier
                k = j + 1
                # DAT-525 r3 (B2a): comments between the identifier and the
                # '(' also make it a call ("lo_export"/**/(...)).
                while k < n:
                    if text[k] in _ASCII_WS:
                        k += 1
                    elif text.startswith("/*", k) or text.startswith("--", k):
                        k = _skip_ws_comments(text, k)
                    else:
                        break
                if k < n and text[k] == "(":
                    quoted_calls.append(text[i + 1 : j])
            if ch == "'" and j < n:  # closed single-quoted literal (r5)
                # Raw contents (escapes/doubling left as-is) for the cypher
                # side-effect scan; the guard only reads it when cypher() is
                # called, so ordinary string data is never word-scanned.
                quote_bodies.append(text[i + 1 : j])
            i = j + 1 if j < n else n
            ev_end = i
            stmt_start = False
            continue
        m = _DOLLAR_RE.match(text, i)
        if m:
            tag = m.group(0)
            end = text.find(tag, i + len(tag))
            if end < 0:
                i = n
            else:
                # DAT-525 r4: capture the body so _query_guard can scan it
                # for side-effect functions when the SQL calls cypher().
                dollar_bodies.append(text[i + len(tag) : end])
                i = end + len(tag)
            ev_end = i
            stmt_start = False
            continue
        wm = _WORD_RE.match(text, i)
        if wm:
            words.append((wm.group(0), stmt_start))
            stmt_start = False
            i += len(wm.group(0))
            ev_end = i
            continue
        if ch == ";":
            seps.append(i)
            stmt_start = True
            i += 1
            continue
        # DAT-525 r3 (B1c/B1d) / r4: PostgreSQL identifiers and dollar tags
        # may contain non-ASCII letters (é$$ is one identifier, $é$ a valid
        # tag); the ASCII-only regexes above cannot lex them faithfully, so
        # fail closed outside literals/comments.  Check ord BEFORE isspace:
        # Python calls U+00A0/U+2003/U+3000 whitespace, but PostgreSQL treats
        # their high-bit bytes as identifier characters (r3's isspace-first
        # order let NBSP$$ through).
        if ord(ch) > 127:
            raise ValueError(
                "read-only mode: non-ASCII characters outside literals are not allowed"
            )
        if not ch.isspace():
            ev_end = i + 1
        i += 1
    tail_dirty = bool(seps) and ev_end > seps[-1]
    return words, seps, quoted_calls, tail_dirty, dollar_bodies, quote_bodies


def _explain_inner(sql):
    """The statement text after EXPLAIN and its optional option list.

    Handles ``EXPLAIN <stmt>``, ``EXPLAIN ANALYZE <stmt>`` and the parenthesized
    form ``EXPLAIN (ANALYZE, VERBOSE, ...) <stmt>`` (DAT-525 r2 S5: the option
    list previously left VERBOSE as the first inner word and fail-closed a
    benign read). The option list is skipped by balanced-paren scanning; any
    malformed residue fails closed, because the inner leading keyword is then
    re-checked against the read allowlist by the caller.
    """
    m = re.match(r"\s*EXPLAIN\b", sql, re.IGNORECASE)
    if not m:
        return sql
    i, n = m.end(), len(sql)
    i = _skip_ws_comments(sql, i)
    if i < n and sql[i] == "(":
        depth = 0
        while i < n:
            # DAT-525 r3: a comment inside the option list must not hide
            # the closing paren (EXPLAIN (ANALYZE /*) SELECT */) CREATE …).
            if sql.startswith("/*", i) or sql.startswith("--", i):
                i = _skip_ws_comments(sql, i)
                continue
            c = sql[i]
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    i += 1
                    break
            i += 1
        i = _skip_ws_comments(sql, i)
    else:
        m2 = re.match(r"ANALYZE\b", sql[i:], re.IGNORECASE)
        if m2:
            i += m2.end()
            i = _skip_ws_comments(sql, i)
    return sql[i:]


def _query_guard(sql):
    """Layers 3+4: checks on the FINAL SQL string that will be executed.

    END is only transaction control as a statement-initial word (SQL
    `COMMIT`'s synonym); as `end(n)` (AGE edge-endpoint function) or the tail
    of a CASE expression it is legitimate.

    Rejects:
    - multi-statement text: psycopg2 speaks the simple protocol, so a `;`
      outside literals/comments would run a second statement; a separator is
      allowed only at the very end (only whitespace/comments may follow it);
    - transaction-control / side-effect words anywhere outside literals and
      comments;
    - forbidden names in "quoted" call position ("set_config"(...) bypasses
      an unquoted word scan);
    - leading keywords outside the read-shaped allowlist (EXPLAIN [ANALYZE]
      must wrap an allowlisted statement).
    """
    words, seps, quoted_calls, tail_dirty, dollar_bodies, quote_bodies = _scan_sql(sql)
    if seps and (len(seps) > 1 or tail_dirty):
        raise ValueError("read-only mode: exactly one statement per request")
    # word check
    for word, stmt_start in words:
        w = word.upper()
        if w == "END" and not stmt_start:
            continue
        if w in FORBIDDEN_QWORDS:
            raise ValueError(f"read-only mode: {word} is not allowed in queries")
    # quoted-call check
    for name in quoted_calls:
        if name.upper() in FORBIDDEN_QWORDS:
            raise ValueError(f"read-only mode: quoted {name!r} is not allowed in queries")
    # DAT-525 r4 (cursor r3 blocker 3): SQL mode can call cypher() directly,
    # and the body sits in a quoted literal the word scan skips.  When the
    # SQL calls cypher (plain or quoted), scan each body for side-effect SQL
    # functions — the same check cypher mode applies.  r5 (panel r4 S1):
    # single-quoted / E'' bodies are scanned too.  AGE 1.6.0 itself rejects
    # a non-dollar-quoted cypher body ("a dollar-quoted string constant is
    # expected", live-verified even for a benign body), so this closes a
    # LATENT guard gap — defense in depth, not an open bypass on this engine.
    calls_cypher = any(w.upper() == "CYPHER" for w, _ in words) or any(
        n.upper() == "CYPHER" for n in quoted_calls
    )
    if calls_cypher:
        for body in dollar_bodies + quote_bodies:
            _cypher_func_guard(body)
    if not words:
        raise ValueError("read-only mode: no statement keyword found")
    first = words[0][0].upper()
    if first == "EXPLAIN":
        # Bodies need no re-scan here: the outer _scan_sql above already
        # captured them from the full SQL (EXPLAIN prefix included).
        inner_words, _, _, _, _, _ = _scan_sql(_explain_inner(sql))
        if not inner_words or inner_words[0][0].upper() not in _READ_KEYWORDS:
            raise ValueError("read-only mode: EXPLAIN needs an inner read-shaped statement")
    elif first not in _READ_KEYWORDS:
        raise ValueError(
            "read-only mode: statements must start with "
            + ", ".join(sorted(_READ_KEYWORDS))
            + " (or EXPLAIN over them)"
        )


def _dollar_tag(text):
    """A dollar-quote tag absent from the given text, for wrapping the cypher
    body: `$` + 16 random hex chars + `$`.  A user-supplied `$$` cannot close
    (or open) the wrapper, which was the B1 cypher-mode escape; fail closed
    if a collision ever happens."""
    for _ in range(5):
        tag = "$_" + secrets.token_hex(8) + "$"
        if tag not in text:
            return tag
    raise ValueError("cannot mint a safe dollar-quote tag for this query")


def run_readonly_query(conn, sql):
    """Layer 2: run the (guard-checked, single-statement) SQL inside
    BEGIN READ ONLY ... ROLLBACK.

    With layer 3 enforcing one statement per request, the wrapped statement
    cannot itself be transaction control, so the transaction ends only at the
    ROLLBACK; layer 1 (default_transaction_read_only=on) remains the backstop
    for anything the guard could miss.
    """
    cur = conn.cursor()
    cur.execute("BEGIN READ ONLY")
    try:
        cur.execute(sql)
        desc = [d[0] for d in cur.description] if cur.description else []
        rows = cur.fetchall()
    finally:
        try:
            cur.execute("ROLLBACK")
        except Exception:
            pass
    return desc, rows


# --- login / session auth (DAT-622) -----------------------------------------


def _now():
    """Indirection over time.time so tests can drive a fake clock."""
    return time.time()


def load_users(path):
    """Load {username: password_hash} from the JSON users file.

    Accepts either {"users": [...]} or a bare list of
    {"username": ..., "password_hash": ...} objects.  Only argon2/bcrypt
    hashes are accepted: a plaintext "password" style value is rejected so
    a miswritten file can never silently enable plaintext comparison.
    """
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    entries = data.get("users") if isinstance(data, dict) else data
    if not isinstance(entries, list):
        raise ValueError('users file must be a JSON list or {"users": [...]}')
    users = {}
    for e in entries:
        if not isinstance(e, dict):
            raise ValueError("each user entry must be an object")
        name = str(e.get("username") or "").strip()
        h = str(e.get("password_hash") or "").strip()
        if not name or not h:
            raise ValueError("every user needs username and password_hash")
        if not h.startswith(("$argon2", "$2a$", "$2b$", "$2y$")):
            raise ValueError(
                f"user {name!r}: password_hash must be an argon2 or bcrypt hash — never plaintext"
            )
        users[name] = h
    return users


def _verify_hash(h, password):
    """Dispatch on the hash prefix; any library problem fails closed."""
    try:
        if h.startswith("$argon2"):
            from argon2 import PasswordHasher
            from argon2.exceptions import VerifyMismatchError

            try:
                return bool(PasswordHasher().verify(h, password))
            except VerifyMismatchError:
                return False
        if h.startswith(("$2a$", "$2b$", "$2y$")):
            import bcrypt

            return bcrypt.checkpw(password.encode("utf-8"), h.encode("ascii"))
    except Exception:
        return False
    return False


def verify_password(username, password, users):
    """True iff username exists and password matches its stored hash.

    Unknown usernames burn a same-cost hash comparison so response timing
    cannot distinguish them from known users with wrong passwords.
    """
    h = users.get(username)
    if not h:
        _verify_hash(
            "$argon2id$v=19$m=65536,t=4,p=1$"
            "c2FsdHNhbHRzYWx0c2FsdA$3q2+7wPlaceholderHashValueDoNotMatch",
            password,
        )
        return False
    return _verify_hash(h, password)


def _login_gate(key, now):
    """Seconds the username is still locked out for; 0 when allowed."""
    rec = LOGIN_FAILS.get(key)
    if rec and now < rec.get("locked_until", 0):
        return int(rec["locked_until"] - now) + 1
    return 0


def _record_login_failure(key, now):
    rec = LOGIN_FAILS.setdefault(key, {"fails": 0, "locked_until": 0})
    rec["fails"] += 1
    if rec["fails"] >= LOGIN_MAX_FAILS:
        over = rec["fails"] - LOGIN_MAX_FAILS
        rec["locked_until"] = now + min(LOGIN_BACKOFF_BASE * (2**over), LOGIN_BACKOFF_CAP)


def _clear_login_failures(key):
    LOGIN_FAILS.pop(key, None)


def connect_db(cfg):
    conn = psycopg2.connect(
        host=cfg["host"],
        port=int(cfg.get("port") or 5432),
        dbname=cfg["database"],
        user=cfg["user"],
        password=cfg.get("password") or "",
        connect_timeout=12,
    )
    conn.autocommit = True
    cur = conn.cursor()
    cur.execute("LOAD 'age'")
    cur.execute('SET search_path = ag_catalog, "$user", public')
    cur.execute("SET default_transaction_read_only = on")  # DAT-525: read-only viewer session
    return conn


class Session:
    def __init__(self):
        self.conn = None
        self.cfg = None
        self.lock = threading.Lock()
        self.auth_sid = None  # owning login session id (DAT-525 reap linkage)
        self.last_used = _now()  # DAT-525: idle-reap stamp

    def ensure_conn(self):
        """Return a live connection, reconnecting from the stored config if dead.

        The remote DB is usually reached through an SSH port-forward that can
        die independently of this app (tunnel restart, network blip, PG
        restart).  A cached psycopg connection in that state is unusable, so
        treat it as disposable: drop it and reconnect from sess.cfg.
        """
        if self.conn is not None and getattr(self.conn, "closed", 0):
            self.close()
        if self.conn is not None:
            return self.conn
        if not self.cfg:
            return None
        self.conn = connect_db(self.cfg)
        return self.conn

    def close(self):
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:
                pass
            self.conn = None


def _reap():
    """Close DB sessions whose login session is gone or idle past TTL (DAT-525).

    Lazy reaper: runs under LOCK on every _authed() call, so expired login
    sessions are pruned and their DB connections explicitly closed at the
    next request.  SESSIONS records without last_used/auth_sid (i.e. the
    bare-handler test fakes) are left alone.  (DAT-525 r2, note G: sessions
    are collected under LOCK but closed only after it is released — sess.close
    can block on network I/O and must not hold the global lock.)
    """
    now = _now()
    doomed = []
    with LOCK:
        for sid, entry in list(AUTH_SESSIONS.items()):
            if now >= entry["expires"]:
                AUTH_SESSIONS.pop(sid, None)
        for sid, sess in list(SESSIONS.items()):
            auth = getattr(sess, "auth_sid", None)
            if AUTH_ENABLED and auth and auth not in AUTH_SESSIONS:
                SESSIONS.pop(sid, None)
                doomed.append(sess)
                continue
            lu = getattr(sess, "last_used", None)
            if lu is not None and now - lu > SESSION_TTL:
                SESSIONS.pop(sid, None)
                doomed.append(sess)
    for sess in doomed:
        sess.close()


def _retry_operational(sess, fn):
    """Run fn(conn); on a mid-flight connection death retry once on a fresh one.

    Covers the dropped-tunnel case where ensure_conn() saw a healthy socket
    that then went away (psycopg2.OperationalError).  Any non-connection error
    (bad SQL, missing graph, ...) propagates unchanged.
    """
    conn = sess.ensure_conn()
    if conn is None:
        return None
    try:
        return fn(conn)
    except psycopg2.OperationalError:
        sess.close()
        conn = sess.ensure_conn()
        if conn is None:
            raise
        return fn(conn)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    # ---------- helpers ----------
    def _send(self, code, body, ctype="application/json", extra=None):
        raw = (
            body
            if isinstance(body, bytes)
            else (json.dumps(body).encode() if ctype == "application/json" else str(body).encode())
        )
        self.send_response(code)
        self.send_header(
            "Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text/") else "")
        )
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        items = extra.items() if isinstance(extra, dict) else (extra or [])
        if (
            self.command == "GET"
            and urlparse(self.path).path in ("/", "/index.html", "/login")
            and not self._cookie(CSRF_COOKIE)
        ):
            items = list(items) + [
                (
                    "Set-Cookie",
                    f"{CSRF_COOKIE}={secrets.token_urlsafe(18)}; {self._cookie_attrs(httponly=False)}",
                )
            ]
        if not self._framing_ok():
            # DAT-525 r2 (B3): the request body was declared but not consumed
            # (or the framing is untrustworthy) — leftover bytes would be
            # parsed as the next request on this keep-alive connection, so
            # the connection must die with this response.
            items = list(items) + [("Connection", "close")]
            self.close_connection = True
        for k, v in items:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _cookie(self, name):
        raw = self.headers.get("Cookie", "")
        if not raw:
            return None
        c = SimpleCookie()
        try:
            c.load(raw)
        except Exception:
            return None
        return c[name].value if name in c else None

    # ---------- DAT-525 request hardening ----------
    def _cookie_attrs(self, httponly=True):
        attrs = "Path=/; HttpOnly; SameSite=Lax"
        if not httponly:
            attrs = "Path=/; SameSite=Lax"
        if self._is_tls():
            attrs += "; Secure"
        return attrs

    def _is_tls(self):
        conn = getattr(self, "connection", None)
        if isinstance(conn, ssl.SSLSocket):
            return True
        return (self.headers.get("X-Forwarded-Proto") or "").strip().lower() == "https"

    def _framing_ok(self):
        """DAT-525 r2 (B3): False when the request framing was not consumed —
        either the declared body was never read by the route (it would be
        parsed as the NEXT request on this keep-alive connection) or the
        Content-Length/Transfer-Encoding framing is untrustworthy.  Any
        response on such a request must close the connection."""
        if self.headers.get("Transfer-Encoding"):
            return False
        n = _strict_cl(self.headers)
        if n is None or n < 0:
            return False
        return not (n > 0 and not getattr(self, "_body_consumed", False))

    def handle_one_request(self):
        # DAT-525 r3 (cursor r2 blocker 2, LIVE-confirmed): ONE Handler
        # instance serves every request on a keep-alive connection, so the
        # consumed-body flag must reset per request — otherwise a single
        # consumed body legitimises every later UNREAD body and smuggling
        # returns on the second request.
        self._body_consumed = False
        super().handle_one_request()

    def _csrf_ok(self):
        # compare_digest on encoded bytes: non-ASCII tokens would raise
        # TypeError on str inputs (traceback + dropped connection on DELETE).
        tok = str(self.headers.get("X-CSRF-Token") or "")
        return bool(tok) and secrets.compare_digest(
            tok.encode(), str(self._cookie(CSRF_COOKIE) or "").encode()
        )

    def _auth_sid(self):
        return (self._authed() or (None,))[0]

    def _rate_check(self):
        ip = (getattr(self, "client_address", None) or ("no-peer",))[0]
        now = _now()
        with LOCK:
            start, n = RATE_BUCKETS.get(ip, (now, 0))
            if now - start >= RATE_WINDOW:
                start, n = now, 0
            n += 1
            if len(RATE_BUCKETS) >= RATE_BUCKET_CAP and ip not in RATE_BUCKETS:
                # hard cap (DAT-525 r2, note B): prune stale buckets, then
                # evict the oldest-inserted until the map fits — a flood of
                # distinct IPs in one window cannot grow the map
                # beyond RATE_BUCKET_CAP entries.
                cutoff = now - RATE_WINDOW
                for k in [k for k, (s, _) in RATE_BUCKETS.items() if s < cutoff]:
                    RATE_BUCKETS.pop(k, None)
                while len(RATE_BUCKETS) >= RATE_BUCKET_CAP:
                    RATE_BUCKETS.pop(next(iter(RATE_BUCKETS)))
            RATE_BUCKETS[ip] = (start, n)
            if n > RATE_LIMIT:
                return False, int(start + RATE_WINDOW - now) + 1
            return True, 0

    def _cookie_sid(self):
        return self._cookie(SESSION_COOKIE), None

    def _authed(self):
        """(sid, entry) for a live login session, else None.

        Expired sessions are pruned server-side on sight, so an expired
        cookie is indistinguishable from a logged-out one.

        Open mode (AUTH_ENABLED False): an anonymous session — every route
        serves without login.
        """
        _reap()
        if not AUTH_ENABLED:
            return "anon", {"user": "anon", "expires": float("inf")}
        sid = self._cookie(AUTH_COOKIE)
        if not sid:
            return None
        with LOCK:
            entry = AUTH_SESSIONS.get(sid)
            if entry is None:
                return None
            if _now() >= entry["expires"]:
                AUTH_SESSIONS.pop(sid, None)
                return None
        return sid, entry

    def _serve_login(self):
        with open(os.path.join(HERE, "login.html"), "rb") as f:
            return self._send(200, f.read(), "text/html")

    def _session(self, create=True):
        sid, _ = self._cookie_sid()
        with LOCK:
            if sid and sid in SESSIONS:
                SESSIONS[sid].last_used = _now()  # DAT-525: idle-reap stamp
                return sid, SESSIONS[sid], False
        if not create:
            return None, None, False
        sid = secrets.token_urlsafe(18)
        sess = Session()
        with LOCK:
            SESSIONS[sid] = sess
        return sid, sess, True

    def _body(self):
        n = _strict_cl(self.headers)
        if n is None:
            raise _BadLength()
        if n > MAX_BODY:
            raise _BodyTooLarge()
        self._body_consumed = True  # framing intact even if JSON parsing fails
        if not n:
            return {}
        return json.loads(self.rfile.read(n).decode("utf-8", "replace"))

    # ---------- routes ----------
    def do_GET(self):
        path = urlparse(self.path).path
        if self.headers.get("Transfer-Encoding"):
            # DAT-525 r2 (B3): BaseHTTPRequestHandler never de-chunks; a
            # chunked body would desync the connection framing.
            return self._send(400, {"error": "Transfer-Encoding requests are not supported"})
        if path == "/healthz":
            return self._send(200, {"ok": True})
        if path in ("/", "/index.html"):
            # unauthenticated browsers get the login page, never the viewer
            if not self._authed():
                return self._serve_login()
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                return self._send(200, f.read(), "text/html")
        if path == "/login":
            return self._serve_login()
        if not self._authed():
            return self._send(401, {"error": "unauthorized"})
        if path == "/api/config":
            return self._send(
                200,
                {
                    "auto": AUTO_CONNECT,
                    "host": SERVER_CONN["host"] if AUTO_CONNECT else "",
                    "port": SERVER_CONN["port"],
                    "database": SERVER_CONN["database"] if AUTO_CONNECT else "",
                    "user": SERVER_CONN["user"] if AUTO_CONNECT else "",
                    "graph": SERVER_CONN["graph"] if AUTO_CONNECT else "",
                },
            )
        if path == "/api/meta":
            cfg = vision_cfg()
            return self._send(
                200,
                {
                    "version": APP_VERSION,
                    "caps": caps.caps_payload(),
                    "vision": {
                        "available": vision_available(),
                        "model": cfg["model"] if vision_available() else None,
                    },
                    "ai": {"available": ai_available()},  # DAT-635: name/model stay server-side
                    "auth": AUTH_ENABLED,
                },
            )
        if path == "/api/connections":
            return self._connections_list()
        if path == "/api/ai/ontology":
            qs = parse_qs(urlparse(self.path).query)
            graph = (qs.get("graph") or [""])[0].strip()
            if not graph:
                _, sess, _ = self._session(create=False)
                graph = ((sess.cfg.get("graph") if sess and sess.cfg else "") or "").strip()
            return self._ai_ontology_endpoint(graph, refresh="1" in (qs.get("refresh") or []))
        if path == "/api/health":
            return self._send(200, {"ok": True, "sessions": len(SESSIONS)})
        if path == "/version":
            return self._send(
                200,
                {
                    "name": "AGEViz",
                    "version": APP_VERSION,
                    "uptime_s": int(time.time() - STARTED_AT),
                },
            )
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            if self.headers.get("Transfer-Encoding"):
                # DAT-525 r2 (B3): BaseHTTPRequestHandler never de-chunks; a
                # chunked body would desync the connection framing.
                return self._send(400, {"error": "Transfer-Encoding requests are not supported"})
            ok, retry = self._rate_check()
            if not ok:
                return self._send(
                    429,
                    {"error": "rate limit exceeded"},
                    extra={"Retry-After": str(retry)},
                )
            if path == "/api/login" and not AUTH_ENABLED:
                return self._send(400, {"error": "authentication disabled (open mode)"})
            if path == "/api/login":
                return self._login(self._body())
            if not self._authed():
                return self._send(401, {"error": "unauthorized"})
            if not self._csrf_ok():
                return self._send(403, {"error": "missing or bad CSRF token"})
            if path == "/api/connect":
                return self._connect(self._body())
            if path == "/api/connections":
                return self._connection_save(self._body())
            if path == "/api/connections/test":
                return self._connection_test(self._body())
            m = VAULT_SUB_RE.match(path)
            if m:
                return self._connection_sub(m.group(2), unquote(m.group(1)))
            if path == "/api/graphs":
                return self._graphs()
            if path == "/api/query":
                return self._query(self._body())
            if path == "/api/colour-advice":
                return self._colour_advice(self._body())
            if path == "/api/ai/query":
                return self._ai_query(self._body())
            if path == "/api/login" and not AUTH_ENABLED:
                return self._send(400, {"error": "authentication disabled (open mode)"})
            if path == "/api/logout":
                return self._logout()
            if path == "/api/disconnect":
                sid, sess, _ = self._session(create=False)
                if sess:
                    sess.close()
                with LOCK:
                    SESSIONS.pop(sid, None)
                return self._send(200, {"ok": True})
        except _BodyTooLarge:
            return self._send(413, {"error": f"request body exceeds {MAX_BODY} bytes"})
        except _BadLength:
            return self._send(400, {"error": "bad Content-Length header"})
        except psycopg2.Error as e:
            msg = str(e).strip().splitlines()[0] if str(e).strip() else "database error"
            return self._send(400, {"error": msg})
        except Exception as e:
            return self._send(400, {"error": str(e)})
        return self._send(404, {"error": "not found"})

    def _connect(self, body):
        cfg = {
            "host": (body.get("host") or "").strip(),
            "port": body.get("port") or 5432,
            "database": (body.get("database") or "").strip(),
            "user": (body.get("user") or "").strip(),
            "password": body.get("password") or "",
            "graph": (body.get("graph") or "").strip(),
        }
        if body.get("use_server") or not cfg["host"]:
            cfg = dict(SERVER_CONN, graph=cfg["graph"] or SERVER_CONN["graph"])
        if not cfg["host"] or not cfg["user"]:
            raise ValueError("host and user are required")
        return self._connect_core(cfg)

    def _connect_core(self, cfg):
        """Shared connect machinery for manual connect and vault one-click.

        DAT-525 credential audit fix: the one-click endpoint now connects
        server-side from the vault profile — the stored password is never
        returned to the browser.  The response carries non-secret connection
        info instead, and the DB session records its owning login session for
        the session reaper.
        """
        conn = connect_db(cfg)
        sid, sess, new = self._session()
        with sess.lock:
            sess.close()
            sess.conn, sess.cfg = conn, cfg
        sess.auth_sid = self._auth_sid()
        graphs = [r[0] for r in self._fetch_all(conn, "SELECT name FROM ag_catalog.ag_graph")]
        graph = cfg["graph"] if cfg["graph"] in graphs else (graphs[0] if graphs else "")
        sess.cfg["graph"] = graph
        extra = {"Set-Cookie": f"{SESSION_COOKIE}={sid}; {self._cookie_attrs()}"} if new else None
        return self._send(
            200,
            {
                "ok": True,
                "graphs": graphs,
                "graph": graph,
                "server_version": self._server_version(conn),
                "user": cfg["user"],
                "host": cfg["host"],
                "port": cfg["port"],
                "database": cfg["database"],
            },
            extra=extra,
        )

    def _login(self, body):
        """Verify credentials against the users file, then mint a session.

        Passwords are only ever compared against argon2/bcrypt hashes read
        from AGEV_USERS_FILE (a secret path — the file never ships with the
        repo).  Failures are rate-limited per username with exponential
        backoff; the error text never distinguishes unknown user from bad
        password.
        """
        username = str(body.get("username") or "").strip()
        password = body.get("password") or ""
        if not username or not password:
            return self._send(400, {"error": "username and password are required"})
        key = username.lower()
        now = _now()
        retry = _login_gate(key, now)
        if retry:
            return self._send(
                429,
                {"error": "too many failed logins", "retry_after": retry},
                extra={"Retry-After": str(retry)},
            )
        try:
            users = load_users(USERS_FILE) if USERS_FILE else {}
        except Exception:
            users = {}  # unreadable/malformed users file fails closed
        if not verify_password(username, password, users):
            _record_login_failure(key, now)
            return self._send(401, {"error": "invalid username or password"})
        _clear_login_failures(key)
        sid = secrets.token_urlsafe(18)
        with LOCK:
            AUTH_SESSIONS[sid] = {"user": username, "expires": _now() + SESSION_TTL}
        extra = {
            "Set-Cookie": f"{AUTH_COOKIE}={sid}; {self._cookie_attrs()}; Max-Age={SESSION_TTL}"
        }
        return self._send(200, {"ok": True, "user": username}, extra=extra)

    def _logout(self):
        """Invalidate the login session server-side and drop its DB session."""
        auth_sid = self._cookie(AUTH_COOKIE)
        with LOCK:
            AUTH_SESSIONS.pop(auth_sid, None)
        db_sid, _ = self._cookie_sid()
        with LOCK:
            sess = SESSIONS.pop(db_sid, None)
        if sess:
            sess.close()
        expire = f"{self._cookie_attrs()}; Max-Age=0"
        return self._send(
            200,
            {"ok": True},
            extra=[
                ("Set-Cookie", f"{AUTH_COOKIE}=; {expire}"),
                ("Set-Cookie", f"{SESSION_COOKIE}=; {expire}"),
            ],
        )

    # ---------- saved servers (DAT-623) ----------
    def _connections_list(self):
        """List the saved servers — NEVER their passwords."""
        out = {"available": vault_available(), "connections": []}
        if not out["available"]:
            return self._send(200, out)
        try:
            with LOCK:
                servers = vault_read().get(VAULT_NAMESPACE, {})
        except Exception as e:
            out["available"] = False
            out["error"] = f"vault unreadable ({type(e).__name__})"
            return self._send(200, out)
        out["connections"] = [{k: p.get(k) for k in VAULT_FIELDS} for p in servers.values()]
        return self._send(200, out)

    def _connection_save(self, body):
        """Create or update a saved profile (POST /api/connections)."""
        if not vault_available():
            return self._send(
                503,
                {"error": "saved servers are disabled (set AGEV_VAULT_FILE and AGEV_VAULT_KEY)"},
            )
        name = str(body.get("name") or "").strip()
        with LOCK:
            data = vault_read()
            servers = _vault_servers(data)
            prof = _vault_profile(body, servers.get(name))
            servers[prof["name"]] = prof
            vault_write(data)
        return self._send(200, {"ok": True, "connection": {k: prof.get(k) for k in VAULT_FIELDS}})

    def _connection_profile(self, name):
        """(profile, decrypted password) for a saved server, else (None, None)."""
        try:
            with LOCK:
                prof = vault_read().get(VAULT_NAMESPACE, {}).get(name)
        except Exception:
            return None, None
        if not prof:
            return None, None
        return prof, _vault_password(prof)

    def _connection_sub(self, action, name):
        """POST /api/connections/<name>/test and /connect (profile-scoped).

        DAT-525 credential audit fix: one-click connect now connects
        server-side from the vault profile — the stored password never
        returns to the browser (no credential in responses).
        """
        prof, pw = self._connection_profile(name)
        if prof is None:
            return self._send(404, {"error": "no such saved server"})
        if action == "test":
            return self._connection_test(dict(prof, password=pw), name=name)
        return self._connect_core(
            {
                "host": prof["host"],
                "port": prof["port"],
                "database": prof["database"],
                "user": prof["user"],
                "graph": prof["graph"],
                "password": pw,
            }
        )

    def _connection_test(self, cfg, name=None):
        """Real psycopg2 connect + graph listing; always answers {ok: ...}."""
        t0 = time.time()
        try:
            conn = connect_db(cfg)
            try:
                graphs = [
                    r[0] for r in self._fetch_all(conn, "SELECT name FROM ag_catalog.ag_graph")
                ]
                version = self._server_version(conn)
            finally:
                conn.close()
        except psycopg2.Error as e:
            msg = str(e).strip().splitlines()[0] if str(e).strip() else "database error"
            return self._send(200, {"ok": False, "name": name, "error": msg})
        except Exception as e:
            return self._send(200, {"ok": False, "name": name, "error": str(e)})
        return self._send(
            200,
            {
                "ok": True,
                "name": name,
                "latency_ms": int((time.time() - t0) * 1000),
                "graphs": graphs,
                "server_version": version,
            },
        )

    def do_DELETE(self):
        path = urlparse(self.path).path
        if self.headers.get("Transfer-Encoding"):
            # DAT-525 r2 (B3): BaseHTTPRequestHandler never de-chunks; a
            # chunked body would desync the connection framing.
            return self._send(400, {"error": "Transfer-Encoding requests are not supported"})
        ok, retry = self._rate_check()
        if not ok:
            return self._send(
                429,
                {"error": "rate limit exceeded"},
                extra={"Retry-After": str(retry)},
            )
        if not self._authed():
            return self._send(401, {"error": "unauthorized"})
        if not self._csrf_ok():
            return self._send(403, {"error": "missing or bad CSRF token"})
        m = VAULT_DEL_RE.match(path)
        if not m:
            return self._send(404, {"error": "not found"})
        if not vault_available():
            return self._send(503, {"error": "saved servers are disabled"})
        name = unquote(m.group(1))
        with LOCK:
            data = vault_read()
            servers = _vault_servers(data)
            if name not in servers:
                return self._send(404, {"error": "no such saved server"})
            del servers[name]
            vault_write(data)
        return self._send(200, {"ok": True})

    def _graphs(self):
        _, sess, _ = self._session(create=False)
        if not sess:
            return self._send(401, {"error": "not connected"})

        def fn(conn):
            return [r[0] for r in self._fetch_all(conn, "SELECT name FROM ag_catalog.ag_graph")]

        graphs = _retry_operational(sess, fn)
        if graphs is None:
            return self._send(401, {"error": "not connected"})
        # DAT-625: the graph listing is a query path too — same hard cap.
        graphs, total, truncated = caps.truncate_rows(graphs)
        out = {"graphs": graphs, "graph": sess.cfg.get("graph", ""), "rowCount": len(graphs)}
        if truncated:
            out["truncated"] = True
            out["totalRows"] = total
            out["rowLimit"] = caps.MAX_ROW_LIMIT
            out["notice"] = (
                f"showing {len(graphs)} of {total} graphs (server cap {caps.MAX_ROW_LIMIT})"
            )
        return self._send(200, out)

    def _server_version(self, conn):
        try:
            cur = conn.cursor()
            cur.execute("SELECT extversion FROM pg_extension WHERE extname='age'")
            row = cur.fetchone()
            cur.execute("SELECT version()")
            return {"age": row[0] if row else None, "postgres": cur.fetchone()[0].split(",")[0]}
        except Exception:
            return {}

    @staticmethod
    def _fetch_all(conn, sql, params=None):
        cur = conn.cursor()
        cur.execute(sql, params)
        return cur.fetchall()

    def _query(self, body):
        _, sess, _ = self._session()
        if not sess or not sess.cfg:
            return self._send(401, {"error": "not connected"})
        mode = body.get("mode") or "cypher"
        text = (body.get("query") or "").strip()
        graph = (body.get("graph") or (sess.cfg or {}).get("graph") or "").strip()
        if not text:
            raise ValueError("empty query")
        if QUERY_ALLOWLIST_RE is not None and not QUERY_ALLOWLIST_RE.match(text):
            raise ValueError("query does not match the configured query allowlist")
        if graph and not IDENT.match(graph):
            raise ValueError("invalid graph name")
        t0 = time.time()
        row_limit = None
        if mode == "sql":
            # Raw SQL is never rewritten (CTEs, comments, trailing semicolons)
            # — the cap is enforced by truncating the fetched rows: the
            # user's own top-level LIMIT is honoured up to the hard max,
            # otherwise the default applies.
            sql = text.rstrip(";")
            row_limit = caps.sql_row_cap(sql)
        else:
            names, cypher_text, row_limit = capped_cypher(text)
            _cypher_func_guard(cypher_text)  # DAT-525 r3: side-effect funcs in RETURN
            cols = ", ".join(f"{n} agtype" for n in names)
            tag = _dollar_tag(cypher_text)
            sql = f"SELECT * FROM cypher('{graph}', {tag}{cypher_text}{tag}) AS ({cols})"
        _query_guard(sql)  # DAT-525 r2: guard the FINAL SQL, after cypher wrapping

        def fn(conn):
            return run_readonly_query(conn, sql)

        with sess.lock:
            out = _retry_operational(sess, fn)
        if out is None:
            return self._send(401, {"error": "not connected"})
        desc, raw = out
        # DAT-625: defence in depth — clamp the fetched rows even when the
        # LIMIT clause already did (covers raw SQL and any rewrite gap).
        cap = row_limit if row_limit is not None else caps.MAX_ROW_LIMIT
        raw, total, truncated = caps.truncate_rows(raw, maximum=cap)
        rows = [{desc[i]: parse_agtype(v) for i, v in enumerate(r)} for r in raw]
        resp = {
            "columns": desc,
            "rows": rows,
            "rowCount": len(rows),
            "ms": int((time.time() - t0) * 1000),
            "sql": sql,
        }
        if truncated:
            resp["truncated"] = True
            resp["totalRows"] = total
            resp["notice"] = f"showing {len(rows)} of {total} rows (server cap {row_limit})"
        if row_limit is not None:
            resp["rowLimit"] = row_limit
        return self._send(200, resp)

    def _colour_advice(self, body):
        """DAT-626: suggest per-label colours via the configured vision model."""
        if not vision_available():
            return self._send(
                503,
                {
                    "error": "colour advisor is not configured "
                    "(set AGEVIZ_VISION_URL and AGEVIZ_VISION_MODEL)",
                    "available": False,
                },
            )
        raw_labels = body.get("labels")
        if not isinstance(raw_labels, list) or not raw_labels:
            raise ValueError("labels must be a non-empty list")
        labels = []
        for item in raw_labels[:MAX_ADVICE_LABELS]:
            if not isinstance(item, dict):
                continue
            label = str(item.get("label") or "").strip()
            if not label or len(label) > 120:
                continue
            labels.append(
                {
                    "label": label,
                    "count": max(0, int(item.get("count") or 0)),
                    "current": normalise_hex(item.get("current")),
                }
            )
        if not labels:
            raise ValueError("no usable labels in request")

        known = {it["label"] for it in labels}
        try:
            data = _vision_chat(
                [
                    {"role": "system", "content": _colour_prompt(labels)},
                    {"role": "user", "content": "Suggest the colours."},
                ]
            )
        except Exception as e:
            return self._send(502, {"error": f"vision endpoint failed: {e}"})
        try:
            content = data["choices"][0]["message"]["content"]
            colors = _parse_vision_json(content).get("colors") or {}
        except (KeyError, IndexError, ValueError, json.JSONDecodeError) as e:
            return self._send(502, {"error": f"vision reply was not usable: {e}"})

        out = {}
        for label, colour in colors.items():
            if label in known:
                c = normalise_hex(colour)
                if c:
                    out[label] = c
        if not out:
            return self._send(502, {"error": "vision reply contained no valid colours"})
        return self._send(200, {"ok": True, "colors": out, "model": vision_cfg()["model"]})

    # ---------- AI query helper (DAT-635) ----------
    def _ai_schema(self, graph):
        """[(label, kind, count)] for one graph — schema facts, never row data."""
        _, sess, _ = self._session(create=False)
        if not sess:
            return []
        if not graph or not IDENT.match(graph):
            return []

        def fn(conn):
            rows = self._fetch_all(
                conn,
                "SELECT name, kind FROM ag_catalog.ag_label "
                "WHERE graph = (SELECT graphid FROM ag_catalog.ag_graph WHERE name = %s)",
                (graph,),
            )
            out = []
            for name, kind in rows:
                name = str(name)
                if not IDENT.match(name):
                    continue
                try:
                    cnt = self._fetch_all(conn, f'SELECT count(*) FROM "{graph}".{name}')[0][0]
                except Exception:
                    cnt = None
                out.append((name, str(kind), cnt))
            return out

        try:
            with sess.lock:
                res = _retry_operational(sess, fn)
        except Exception:
            return []
        return res or []

    def _ai_ontology(self, graph, refresh=False):
        """DAT-746: derived schema ontology for the live connection.

        Returns {"ontology": dict, "cached": bool, "age_s": float, "stale": bool}
        or None when there is no connection / usable graph.  The cached build
        is reused only while its catalog fingerprint still matches, so a DDL
        change (new/dropped column, new label) rebuilds before the next AI
        answer instead of serving the old schema.  If a rebuild fails after a
        change, the last build is returned flagged stale=True — never silently
        presented as fresh.
        """
        _, sess, _ = self._session(create=False)
        if not sess or not sess.cfg:
            return None
        if not graph or not IDENT.match(graph):
            return None
        key = (str(sess.cfg.get("host")), str(sess.cfg.get("database")), graph)
        now = time.time()
        with ONTOLOGY_LOCK:
            entry = ONTOLOGY_CACHE.get(key)

        def fetch_for(conn):
            return lambda sql, params=None: self._fetch_all(conn, sql, params)

        if entry is not None and not refresh and now - entry["built_at"] < ONTOLOGY_TTL:
            try:
                with sess.lock:
                    fp = _retry_operational(
                        sess, lambda conn: ontology.fingerprint(fetch_for(conn))
                    )
            except Exception:
                fp = None
            if fp is not None and fp == entry["fingerprint"]:
                return {
                    "ontology": entry["ontology"],
                    "cached": True,
                    "age_s": round(now - entry["built_at"], 1),
                    "stale": False,
                }

        def build_both(conn):
            f = fetch_for(conn)
            return ontology.build(f, graph), ontology.fingerprint(f)

        try:
            with sess.lock:
                ont, fp = _retry_operational(sess, build_both)
        except Exception:
            if entry is not None:
                return {
                    "ontology": entry["ontology"],
                    "cached": True,
                    "age_s": round(now - entry["built_at"], 1),
                    "stale": True,
                }
            return None
        if not ont:
            return None
        with ONTOLOGY_LOCK:
            ONTOLOGY_CACHE[key] = {"ontology": ont, "fingerprint": fp, "built_at": now}
            while len(ONTOLOGY_CACHE) > 32:  # keep the cache bounded
                oldest = min(ONTOLOGY_CACHE, key=lambda k: ONTOLOGY_CACHE[k]["built_at"])
                if oldest == key:
                    break
                ONTOLOGY_CACHE.pop(oldest, None)
        return {"ontology": ont, "cached": False, "age_s": 0.0, "stale": False}

    def _ai_ontology_endpoint(self, graph, refresh=False):
        """GET /api/ai/ontology — the derived ontology plus its freshness."""
        onto = self._ai_ontology(graph, refresh=refresh)
        if onto is None:
            return self._send(
                400,
                {"error": "no schema ontology available — connect to a database and name a graph"},
            )
        return self._send(
            200,
            {
                "ok": True,
                "ontology": onto["ontology"],
                "cached": onto["cached"],
                "age_s": onto["age_s"],
                "stale": onto["stale"],
            },
        )

    def _ai_query(self, body):
        """DAT-635: turn a plain-language ask into a Cypher/SQL suggestion.

        Gated on AGEVIZ_AI_KEY + AGEVIZ_AI_MODEL; upstream errors become a 502
        whose message is redacted of key/base URL/model.  The suggestion is
        returned, never executed.
        """
        if not ai_available():
            return self._send(
                400,
                {
                    "error": "AI helper is not configured (set AGEVIZ_AI_KEY and AGEVIZ_AI_MODEL)",
                    "available": False,
                },
            )
        ask = str(body.get("ask") or "").strip()
        if not ask:
            raise ValueError("empty ask")
        if len(ask) > AI_MAX_ASK:
            raise ValueError(f"ask too long (max {AI_MAX_ASK} chars)")
        sql_mode = bool(body.get("sqlMode"))
        _, sess, _ = self._session(create=False)
        graph = (body.get("graph") or (sess.cfg.get("graph") if sess else "") or "").strip()
        if graph and not IDENT.match(graph):
            raise ValueError("invalid graph name")
        schema_lines = []
        for name, kind, cnt in self._ai_schema(graph)[:AI_MAX_SCHEMA_ENTRIES]:
            what = "edges" if kind == "e" else "nodes"
            schema_lines.append(f"- {name}: {cnt if cnt is not None else '?'} {what}")
        onto = self._ai_ontology(graph)
        ontology_lines = ontology.render(onto["ontology"]) if onto else []
        try:
            data = _ai_chat(
                [
                    {
                        "role": "system",
                        "content": _ai_prompt(ask, schema_lines, sql_mode, graph, ontology_lines),
                    },
                    {"role": "user", "content": ask},
                ]
            )
        except Exception as e:
            return self._send(502, {"error": _redact_ai(f"AI endpoint failed: {e}")})
        try:
            content = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            return self._send(502, {"error": "AI reply was not usable"})
        query = _strip_query_reply(content)
        if not query:
            return self._send(502, {"error": "AI returned an empty query"})
        return self._send(200, {"ok": True, "query": query})


def main():
    import signal

    port = int(os.environ.get("PORT", "8000"))
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)

    def _stop(signum, _frame):
        # shutdown() blocks until serve_forever's loop exits, so it must not
        # run on the same thread the signal handler occupies.
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    print(
        f"AGEViz {APP_VERSION} listening on :{port} (auto-connect={'yes' if AUTO_CONNECT else 'no'})",
        flush=True,
    )
    if not USERS_FILE:
        if AUTH_ENABLED:
            print(
                "auth: AGEV_AUTH_ENABLED=1 without AGEV_USERS_FILE — login fails closed "
                "(nobody can log in)",
                flush=True,
            )
        else:
            print(
                "auth: OPEN MODE — no AGEV_USERS_FILE: anyone who can reach this port uses "
                "the viewer without login; set AGEV_USERS_FILE to require login",
                flush=True,
            )
    else:
        try:
            print(f"auth: {len(load_users(USERS_FILE))} user(s) from {USERS_FILE}", flush=True)
        except Exception as e:
            print(
                f"auth: users file unreadable ({type(e).__name__}) — login fails closed", flush=True
            )
        if VAULT_FILE or VAULT_KEY:
            if vault_available():
                print(f"vault: saved servers at {VAULT_FILE} (encrypted)", flush=True)
            else:
                print(
                    "vault: AGEV_VAULT_FILE/AGEV_VAULT_KEY set but unusable "
                    "(bad key or missing cryptography) — saved servers disabled",
                    flush=True,
                )
        else:
            print("vault: no AGEV_VAULT_FILE set — saved servers disabled", flush=True)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
        print("AGEViz shut down cleanly", flush=True)


if __name__ == "__main__":
    main()
