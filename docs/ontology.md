# Schema ontology for the AI query helper (DAT-746)

`POST /api/ai/query` generates Cypher/SQL from a plain-language ask. Alongside
the flat AGE label counts (`_ai_schema`), the prompt now carries a **schema
ontology derived from the live database** (`ontology.py`), rebuilt on demand
and refreshed automatically when the schema changes — nothing is
hand-maintained.

## What is derived

- **Relational schema** — every table/view outside `pg_catalog`,
  `information_schema` and `ag_catalog`, with columns, types, PK marks and
  `NOT NULL`, bounded per table (`MAX_TABLE_COLUMNS`) and overall
  (`MAX_TABLES`).
- **Foreign keys** — `from.columns -> to.columns` pairs, each labelled
  `rule: depends_on`, `transitive: true`.
- **Derived transitive relationships** — the closure of `depends_on`
  (`A => C` via `B`), OWL `owl:TransitiveProperty`-style, capped at
  `TRANSITIVE_MAX_DEPTH` hops. A multi-hop schema question ("which tables
  feed X") is answered by one lookup over the closure instead of hop-by-hop
  retrieval.
- **AGE graph structure** — vertex/edge labels with element counts, sampled
  property **keys** (never values) and, per edge type, the vertex-label pairs
  it actually connects (decoded from the label id inside a sampled `graphid`).
  `connects` is treated as a transitive relation too (`Person => City` via
  `WORKS_AT -> LOCATED_IN`).

No row data and no property values enter the ontology: only catalog rows,
`count(*)` and `jsonb_object_keys(...)`.

## Refresh

- The ontology is cached per `(host, database, graph)` for
  `AGEVIZ_ONTOLOGY_TTL` seconds (default `300`, `0` = rebuild every request).
- Every request also compares a cheap catalog **fingerprint** (column list +
  AGE labels). A DDL change (added/dropped column, renamed table, new label)
  changes the digest and forces a rebuild *before* the next AI answer, so
  stale-schema context never survives a schema change.
- If a rebuild fails, the last build is returned flagged `stale: true` rather
  than presented as fresh.

## Endpoints

- `GET /api/ai/ontology` — the derived ontology for the connection's graph
  (`?graph=<name>` to override, `?refresh=1` to force a rebuild):
  `{"ok": true, "ontology": {...}, "cached": bool, "age_s": n, "stale": bool}`.
  400 when no database connection is open.
- `POST /api/ai/query` — unchanged response shape; the ontology lines are
  added to the system prompt automatically.

## Environment

| Env var | Meaning |
|---|---|
| `AGEVIZ_ONTOLOGY_TTL` | seconds a cached ontology is reused before a rebuild (default `300`, `0` = always) |
