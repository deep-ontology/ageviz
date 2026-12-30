"""DAT-746: schema ontology derived from the live PostgreSQL / Apache AGE catalog.

AGEViz's AI query helper used to feed the model only a flat list of AGE label
counts (`_ai_schema`), so it had no structured knowledge of the database it
was generating Cypher/SQL for.  This module derives a compact *ontology* of
the live database each time it is asked — never hand-maintained, never
cached across schema changes — and renders it into the prompt context:

* relational schema: every user table/view with its columns, types, PK marks
  and foreign keys (pg_class / pg_attribute / pg_constraint);
* graph schema: the graph's vertex and edge labels, their element counts,
  sampled property KEYS (never values) and which vertex labels each edge
  type actually connects (decoded from the label id inside a sampled graphid);
* DERIVED relationships carrying OWL `TransitiveProperty` metadata:
  - `depends_on` (a table -> the table its FK points at) is transitive, so
    the ontology precomputes its closure: `A => C` via `A -> B -> C`;
  - `connects` (vertex label -> vertex label through an edge type) is
    treated the same way, so "how are Person nodes connected?" is answered
    from the closure instead of hop-by-hop retrieval.

The fetch contract is a callable ``fetch(sql, params=None) -> list[tuple]`` so
the builder is pure with respect to the database and trivially testable with
a fake.  Every query is read-only; only catalog rows, ``count(*)`` and
property KEY names ever enter the ontology (no property values, no row data).
"""

import hashlib

ONTOLOGY_MAX_CHARS = 6000

# Closure bounds — the ontology is context, not a graph database.
TRANSITIVE_MAX_DEPTH = 4
GRAPH_REACH_MAX_DEPTH = 3
MAX_DERIVED = 40
MAX_TABLES = 80
MAX_TABLE_COLUMNS = 25
MAX_EDGE_PAIRS = 12
PROP_SAMPLE_ROWS = 50
PROP_KEYS_MAX = 12
EDGE_SAMPLE_ROWS = 500

# System schemas are noise for query generation; ag_catalog is AGE's own
# bookkeeping (ag_graph / ag_label), which the graph section already covers.
SYSTEM_SCHEMAS = ("pg_catalog", "information_schema", "ag_catalog")

TABLE_COLUMNS_SQL = """
SELECT n.nspname, c.relname, c.relkind::text, a.attname,
       format_type(a.atttypid, a.atttypmod), a.attnotnull,
       EXISTS (SELECT 1 FROM pg_index i
               WHERE i.indrelid = c.oid AND i.indisprimary
                 AND a.attnum = ANY(i.indkey)) AS is_pk
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
WHERE c.relkind IN ('r','p','v','m','f')
  AND n.nspname NOT IN ('pg_catalog','information_schema','ag_catalog')
ORDER BY 1, 2, a.attnum
"""

FK_SQL = """
SELECT n.nspname, c.relname, con.conname,
       (SELECT array_agg(a.attname ORDER BY k.ord)
          FROM unnest(con.conkey) WITH ORDINALITY k(attnum, ord)
          JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum),
       rn.nspname, rc.relname,
       (SELECT array_agg(a.attname ORDER BY k.ord)
          FROM unnest(con.confkey) WITH ORDINALITY k(attnum, ord)
          JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = k.attnum)
FROM pg_constraint con
JOIN pg_class c ON c.oid = con.conrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_class rc ON rc.oid = con.confrelid
JOIN pg_namespace rn ON rn.oid = rc.relnamespace
WHERE con.contype = 'f'
  AND n.nspname NOT IN ('pg_catalog','information_schema','ag_catalog')
ORDER BY 1, 2, 3
"""

# The AGE catalog query is the one wrapper that may not exist (a plain
# PostgreSQL database without AGE): callers catch and skip the graph section.
AGE_LABEL_SQL = """
SELECT l.name, l.kind::text, l.id::text, n.nspname, c.relname
FROM ag_catalog.ag_label l
JOIN pg_class c ON c.oid = l.relation
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE l.graph = (SELECT graphid FROM ag_catalog.ag_graph WHERE name = %s)
ORDER BY l.id
"""

GENERIC_LABELS = ("_ag_label_vertex", "_ag_label_edge")

AGE_LABEL_RELATIONS_SQL = """
SELECT n.nspname, c.relname
FROM ag_catalog.ag_label l
JOIN pg_class c ON c.oid = l.relation
JOIN pg_namespace n ON n.oid = c.relnamespace
"""

# Cheap per-request check that the cached ontology still matches the catalog:
# one row per column plus one per AGE label.  A DDL change (added/dropped
# column, renamed table, new label) changes the digest, so the next AI call
# rebuilds before answering — stale-schema context never survives a change.
FINGERPRINT_SQL = """
SELECT n.nspname||'.'||c.relname||'.'||a.attname||'.'||format_type(a.atttypid, a.atttypmod)
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
WHERE n.nspname NOT IN ('pg_catalog','information_schema','ag_catalog')
  AND c.relkind IN ('r','p','v','m','f')
ORDER BY 1
"""

LABEL_FINGERPRINT_SQL = "SELECT l.name, l.kind::text FROM ag_catalog.ag_label l ORDER BY 1, 2"

REL_KIND = {"r": "table", "p": "table", "v": "view", "m": "view", "f": "table"}


def _qi(ident):
    """Quote a PostgreSQL identifier (graph/label names come from the catalog)."""
    return '"' + str(ident).replace('"', '""') + '"'


def _graph_labels(fetch, graph):
    """[(label, kind, label_id, relation_nspname, relation_relname)] or []."""
    try:
        rows = fetch(AGE_LABEL_SQL, (graph,))
    except Exception:
        return []
    out = []
    for name, kind, lid, nsp, rel in rows or []:
        out.append((str(name), str(kind), str(lid), str(nsp), str(rel)))
    return out


def _label_relations(fetch):
    """(schema, table) of EVERY AGE label backing table in this database.

    Excluded from the relational table list even when no graph is named: the
    graph section describes labels, and their backing tables (id, properties /
    start_id, end_id) are AGE internals, not schema an AI should join on.
    """
    try:
        rows = fetch(AGE_LABEL_RELATIONS_SQL)
    except Exception:
        return set()
    return {(str(nsp), str(rel)) for nsp, rel in (rows or [])}


def _tables(fetch, label_relations):
    """Tables/views with columns, skipping AGE's per-label backing tables."""
    rows = fetch(TABLE_COLUMNS_SQL) or []
    by_name = {}
    for nsp, rel, relkind, att, typ, notnull, is_pk in rows:
        if (str(nsp), str(rel)) in label_relations:
            continue
        name = f"{nsp}.{rel}"
        entry = by_name.setdefault(
            name,
            {
                "schema": str(nsp),
                "name": str(rel),
                "kind": REL_KIND.get(str(relkind), "table"),
                "columns": [],
            },
        )
        entry["columns"].append(
            {
                "name": str(att),
                "type": str(typ),
                "not_null": bool(notnull),
                "pk": bool(is_pk),
            }
        )
    tables = [by_name[k] for k in sorted(by_name)]
    for t in tables:
        t["column_count"] = len(t["columns"])
        t["columns"] = t["columns"][:MAX_TABLE_COLUMNS]
    return tables[:MAX_TABLES]


def _fks(fetch, table_names):
    """Foreign keys among the known tables, labelled as transitive depends_on."""
    out = []
    for nsp, rel, conname, cols, rnsp, rrel, rcols in fetch(FK_SQL) or []:
        src = f"{nsp}.{rel}"
        dst = f"{rnsp}.{rrel}"
        if src not in table_names or dst not in table_names:
            continue
        out.append(
            {
                "from": src,
                "to": dst,
                "from_columns": [str(c) for c in (cols or [])],
                "to_columns": [str(c) for c in (rcols or [])],
                "name": str(conname),
                "rule": "depends_on",
                "transitive": True,
            }
        )
    out.sort(key=lambda r: (r["from"], r["to"], r["name"]))
    return out


def _closure(edges, max_depth, max_pairs):
    """All reachable (src, dst) paths up to max_depth — simple paths only.

    ``edges`` is a list of (src, dst, label).  Returns derived pairs only
    (paths of depth >= 2), each {"from", "to", "depth", "nodes": [intermediate
    node names], "edges": [edge labels along the path]}, sorted by (depth,
    from, to) and capped at max_pairs.  Depth 1 (a direct edge) is already
    visible in the primary relationship list, so it is not repeated here.
    """
    adj = {}
    for src, dst, label in edges:
        adj.setdefault(src, []).append((dst, label))
    found = {}

    def walk(start, node, nodes, labels, seen):
        if len(labels) >= max_depth:
            return
        for nxt, label in sorted(adj.get(node, [])):
            if nxt in seen:
                continue
            path_labels = labels + [label]
            path_nodes = nodes + [nxt]
            key = (start, nxt)
            cand = {
                "from": start,
                "to": nxt,
                "depth": len(path_labels),
                "nodes": path_nodes[1:-1],
                "edges": path_labels,
            }
            if key not in found or cand["depth"] < found[key]["depth"]:
                found[key] = cand
            walk(start, nxt, path_nodes, path_labels, seen | {nxt})

    for start in sorted(adj):
        walk(start, start, [start], [], {start})

    derived = [d for d in found.values() if d["depth"] >= 2]
    derived.sort(key=lambda d: (d["depth"], d["from"], d["to"]))
    return derived[:max_pairs]


def _graph_section(fetch, graph, labels):
    """Counts, property keys and edge connections for one AGE graph."""
    ids = {lid: name for name, _kind, lid, _n, _r in labels}
    vertex, edge = [], []
    for name, kind, _lid, nsp, rel in labels:
        if name in GENERIC_LABELS:
            continue
        table = f"{_qi(nsp)}.{_qi(rel)}"
        try:
            count = int(fetch(f"SELECT count(*) FROM {table}")[0][0])
        except Exception:
            count = None
        try:
            props = fetch(
                "SELECT DISTINCT k FROM ("
                " SELECT jsonb_object_keys(properties::text::jsonb) AS k"
                f" FROM (SELECT properties FROM {table} LIMIT {PROP_SAMPLE_ROWS}) s"
                ") x ORDER BY 1"
            )
            keys = [str(r[0]) for r in (props or [])][:PROP_KEYS_MAX]
        except Exception:
            keys = []
        entry = {"label": name, "count": count, "properties": keys}
        if kind == "e":
            entry["connections"] = []
            try:
                pairs = fetch(
                    "SELECT (start_id::text::bigint >> 48) AS s,"
                    " (end_id::text::bigint >> 48) AS e, count(*) AS n"
                    f" FROM (SELECT start_id, end_id FROM {table} LIMIT {EDGE_SAMPLE_ROWS}) q"
                    " GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2"
                )
                for s, e, n in (pairs or [])[:MAX_EDGE_PAIRS]:
                    entry["connections"].append(
                        {
                            "from": ids.get(str(s), f"label#{s}"),
                            "to": ids.get(str(e), f"label#{e}"),
                            "edges": int(n),
                        }
                    )
            except Exception:
                entry["connections"] = []
            edge.append(entry)
        else:
            vertex.append(entry)
    return {"name": graph, "vertex_labels": vertex, "edge_labels": edge}


def _graph_reach(graph_section):
    """Transitive closure of `connects` over the graph's label structure."""
    edges = []
    for e in graph_section["edge_labels"]:
        for c in e["connections"]:
            edges.append((c["from"], c["to"], e["label"]))
    return _closure(edges, GRAPH_REACH_MAX_DEPTH, MAX_DERIVED)


def _hash(payload):
    blob = repr(payload).encode("utf-8", "replace")
    return hashlib.md5(blob, usedforsecurity=False).hexdigest()[:12]


def fingerprint(fetch):
    """Cheap digest of the live catalog — changes on any schema DDL.

    Used by the handler to decide, on every AI request, whether the cached
    ontology is still current.  AGE labels are included when AGE is present;
    a plain PostgreSQL database simply contributes its columns.
    """
    parts = [str(r[0]) for r in (fetch(FINGERPRINT_SQL) or []) if r and r[0]]
    try:
        parts += [f"label:{r[0]}:{r[1]}" for r in (fetch(LABEL_FINGERPRINT_SQL) or [])]
    except Exception:
        pass
    return hashlib.md5(
        "|".join(parts).encode("utf-8", "replace"), usedforsecurity=False
    ).hexdigest()[:12]


def build(fetch, graph):
    """Derive the ontology for one connected database + graph.

    ``fetch(sql, params=None)`` is expected to return a list of row tuples.
    Missing AGE (a plain PostgreSQL database) simply yields an ontology with
    an empty graph section rather than failing the AI path.
    """
    labels = _graph_labels(fetch, graph) if graph else []
    tables = _tables(fetch, _label_relations(fetch))
    table_names = {f"{t['schema']}.{t['name']}" for t in tables}
    fks = _fks(fetch, table_names)
    derived = _closure(
        [(f["from"], f["to"], f["rule"]) for f in fks], TRANSITIVE_MAX_DEPTH, MAX_DERIVED
    )

    graph_section = None
    if graph and labels:
        graph_section = _graph_section(fetch, graph, labels)
        graph_section["derived_reach"] = _graph_reach(graph_section)

    ontology = {
        "tables": tables,
        "foreign_keys": fks,
        "derived": derived,
        "graph": graph_section,
    }
    ontology["schema_hash"] = _hash(
        {
            "tables": [
                (
                    t["schema"],
                    t["name"],
                    t["kind"],
                    [(c["name"], c["type"], c["pk"]) for c in t["columns"]],
                )
                for t in tables
            ],
            "fks": [(f["from"], f["to"], tuple(f["from_columns"])) for f in fks],
            "labels": [
                (lbl["label"], lbl.get("connections", []))
                for lbl in (graph_section or {}).get("vertex_labels", [])
            ]
            + [
                (lbl["label"], lbl.get("connections", []))
                for lbl in (graph_section or {}).get("edge_labels", [])
            ],
        }
    )
    return ontology


def _column_text(col):
    bits = f"{col['name']} {col['type']}"
    if col["pk"]:
        bits += " PK"
    elif col["not_null"]:
        bits += " NOT NULL"
    return bits


def _plural(n, word):
    if n is None:
        return f"? {word}s"
    return f"{n} {word}" + ("" if n == 1 else "s")


def render(ont, budget=ONTOLOGY_MAX_CHARS):
    """Compact prompt lines for an ontology, bounded to ``budget`` chars."""
    if not ont:
        return []
    g = ont.get("graph") or {}
    tables = ont.get("tables") or []
    lines = [
        "Schema ontology (derived from the live PostgreSQL catalog; "
        f"schema_hash={ont.get('schema_hash', '?')}; {len(tables)} tables, "
        f"{len(g.get('vertex_labels', []))} vertex labels, "
        f"{len(g.get('edge_labels', []))} edge labels). "
        "Use ONLY names that appear here — do not invent tables, columns, labels or edges."
    ]
    if tables:
        lines.append("PostgreSQL tables (name (kind): columns):")
        for t in tables:
            cols = ", ".join(_column_text(c) for c in t["columns"])
            more = t.get("column_count", len(t["columns"])) - len(t["columns"])
            if more > 0:
                cols += f", ... (+{more} more columns)"
            lines.append(f"- {t['schema']}.{t['name']} ({t['kind']}): {cols}")
    fks = ont.get("foreign_keys") or []
    if fks:
        lines.append("Foreign keys (rule depends_on, transitive=True; A->B means A references B):")
        for f in fks:
            lines.append(
                f"- {f['from']}.{','.join(f['from_columns'])} -> {f['to']}.{','.join(f['to_columns'])}"
            )
    derived = ont.get("derived") or []
    if derived:
        lines.append("Derived transitive relationships (rule depends_on*, transitive=True):")
        for d in derived:
            via = " -> ".join(d.get("nodes") or [])
            lines.append(
                f"- {d['from']} => {d['to']} (depth {d['depth']}"
                + (f" via {via}" if via else "")
                + ")"
            )
    if g:
        lines.append(f"Apache AGE graph '{g['name']}' labels:")
        for v in g.get("vertex_labels", []):
            props = ", ".join(v.get("properties", []))
            lines.append(
                f"- vertex {v['label']}: {_plural(v.get('count'), 'node')}"
                + (f" (property keys: {props})" if props else "")
            )
        for e in g.get("edge_labels", []):
            conns = ", ".join(
                f"{c['from']} -> {c['to']} ({c['edges']})" for c in e.get("connections", [])
            )
            props = ", ".join(e.get("properties", []))
            lines.append(
                f"- edge {e['label']}: {_plural(e.get('count'), 'edge')}"
                + (f", connects {conns}" if conns else "")
                + (f" (property keys: {props})" if props else "")
            )
        reach = g.get("derived_reach") or []
        if reach:
            lines.append("Derived graph reachability (rule connects*, transitive=True):")
            for r in reach:
                via = " -> ".join(r.get("edges") or [])
                lines.append(
                    f"- {r['from']} => {r['to']} (depth {r['depth']}"
                    + (f" via {via}" if via else "")
                    + ")"
                )

    out, used = [], 0
    for idx, line in enumerate(lines):
        cost = len(line) + 1
        if used + cost > budget:
            out.append(f"- ... ({len(lines) - idx} more ontology line(s) omitted: context budget)")
            break
        out.append(line)
        used += cost
    return out
