"""DAT-529: live Apache AGE integration test (skips cleanly without a server).

Enabled by AGEV_TEST_AGE=1. Points at 127.0.0.1:5432 by default, which is what
the CI service container maps. Locally, point it at any AGE server (it only
creates/drops its own 'ageviz_ci_test' graph, never 'demo'):

    AGEV_TEST_AGE=1 AGEV_TEST_PGPORT=15432 python -m unittest tests.test_age_integration -v

If AGEV_TEST_AGE is unset, or the server is unreachable, the module SKIPS —
never fails. CI sets the env var and additionally asserts the run was not
skipped, so a dead service container fails the job there.
"""

import os
import re
import unittest

import psycopg2

import app

# Dedicated test graph: this module DROPs and re-creates it every run, so it
# must never be the shipped 'demo' graph (pointing the module at a real
# server would otherwise destroy demo data). r2 fix.
GRAPH = "ageviz_ci_test"
VERTEX_COUNT = 4
EDGE_COUNT = 3

HOST = os.environ.get("AGEV_TEST_PGHOST", "127.0.0.1")
PORT = int(os.environ.get("AGEV_TEST_PGPORT", "5432"))
DATABASE = os.environ.get("AGEV_TEST_PGDATABASE", "postgres")
USER = os.environ.get("AGEV_TEST_PGUSER", "postgres")
PASSWORD = os.environ.get("AGEV_TEST_PGPASSWORD", "postgres")


def _connect():
    """Connect through the repo's db layer (app.connect_db).

    DAT-525 makes connect_db enforce a read-only session
    (SET default_transaction_read_only = on).  This module is a SEEDER: it
    runs the demo seed script (CREATE EXTENSION / create_graph) and drops its
    own throwaway graph, so it lifts that session default on this connection
    only.  The guard on user SQL lives elsewhere (run_readonly_query wraps
    every request in BEGIN READ ONLY ... ROLLBACK) and is unaffected.
    """
    conn = app.connect_db(
        {
            "host": HOST,
            "port": PORT,
            "database": DATABASE,
            "user": USER,
            "password": PASSWORD,
            "graph": GRAPH,
        }
    )
    with conn.cursor() as cur:
        cur.execute("SET default_transaction_read_only = off")
    return conn


def _cypher(conn, query):
    """Run a Cypher statement through the AGE wrapper the app itself uses."""
    names, sql = app.build_query(query)
    cur = conn.cursor()
    cur.execute(
        f"SELECT * FROM cypher('{GRAPH}', $$ {sql} $$) AS ({', '.join(f'{n} agtype' for n in names)})"
    )
    return cur.fetchall()


class TestAgeIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("AGEV_TEST_AGE", "").strip().lower() not in ("1", "true"):
            raise unittest.SkipTest(
                "set AGEV_TEST_AGE=1 to run against a live Apache AGE (see module docstring)"
            )
        try:
            cls.conn = _connect()
        except psycopg2.OperationalError as e:
            raise unittest.SkipTest(
                f"Apache AGE unreachable at {HOST}:{PORT} ({type(e).__name__}) — skipping"
            ) from e
        cur = cls.conn.cursor()
        # Idempotent re-seed: drop the dedicated test graph if a previous run left it.
        cur.execute(
            "DO $$ BEGIN PERFORM ag_catalog.drop_graph(%s, true);"
            " EXCEPTION WHEN undefined_object OR invalid_schema_name THEN NULL; END $$;",
            (GRAPH,),
        )
        with open(os.path.join(os.path.dirname(__file__), "..", "scripts", "seed_graph.sql")) as f:
            seed = f.read()
        # Scope the graph-name rewrite to the create_graph()/cypher() call sites
        # and pin the exact token count, so a future unrelated 'demo' literal in
        # the seed cannot be silently retargeted (DAT-529 r4, panel S4).
        token = "'demo'"
        expected = 2  # create_graph('demo') + cypher('demo', ...) — see seed_graph.sql
        if seed.count(token) != expected:
            raise ValueError(
                f"seed_graph.sql 'demo' token count drifted: {seed.count(token)} != {expected}"
            )
        scoped = re.sub(
            r"(create_graph\(|cypher\()'demo'", lambda m: m.group(1) + f"'{GRAPH}'", seed
        )
        if scoped.count(f"'{GRAPH}'") != expected:
            raise ValueError("scoped rewrite missed a graph token")
        if token in scoped:
            raise ValueError("a non-graph 'demo' literal was left behind")
        cur.execute(scoped)
        cls.server_version = {}
        try:
            cur.execute("SELECT extversion FROM pg_extension WHERE extname='age'")
            cls.server_version["age"] = cur.fetchone()[0]
            cur.execute("SELECT version()")
            cls.server_version["postgres"] = cur.fetchone()[0].split(",")[0]
        except Exception:
            pass

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "conn", None) is not None:
            cls.conn.close()

    def test_seeded_vertex_count(self):
        rows = _cypher(self.conn, "MATCH (n) RETURN count(n)")
        self.assertEqual(app.parse_agtype(rows[0][0]), VERTEX_COUNT)

    def test_seeded_edge_count(self):
        rows = _cypher(self.conn, "MATCH ()-[e]->() RETURN count(e)")
        self.assertEqual(app.parse_agtype(rows[0][0]), EDGE_COUNT)

    def test_vertex_agtype_roundtrip(self):
        rows = _cypher(self.conn, f"MATCH (n:Person) RETURN n ORDER BY n.name LIMIT {VERTEX_COUNT}")
        people = [app.parse_agtype(r[0]) for r in rows]
        self.assertEqual(len(people), 2)
        self.assertEqual(
            sorted(p["properties"]["name"] for p in people), ["Ada Lovelace", "Charles Babbage"]
        )

    def test_path_agtype_roundtrip(self):
        # A path's agtype array carries NESTED ::vertex/::edge suffixes that
        # only the full suffix strip (parse_agtype regex 1) removes — the
        # trailing ::type strip alone cannot (break-proof Mutation A red here).
        rows = _cypher(self.conn, "MATCH p=()-[]->() RETURN p LIMIT 3")
        self.assertEqual(len(rows), 3)
        for (raw,) in rows:
            path = app.parse_agtype(raw)
            self.assertIsInstance(path, list)
            self.assertEqual(len(path), 3)  # vertex, edge, vertex
            self.assertIn("start_id", path[1])
            self.assertIn("end_id", path[1])


ONT_GRAPH = "ageviz_ont_test"
ONT_SCHEMA = "ageviz_ont_fixture"


class TestOntologyLive(unittest.TestCase):
    """DAT-746: the derived ontology against a real PostgreSQL/AGE server.

    Proves the catalog queries actually run on AGE (label relations, graphid
    decoding, property-key sampling) and that a DDL change invalidates the
    handler's cached ontology before the next AI answer.
    """

    @classmethod
    def setUpClass(cls):
        if os.environ.get("AGEV_TEST_AGE", "").strip().lower() not in ("1", "true"):
            raise unittest.SkipTest(
                "set AGEV_TEST_AGE=1 to run against a live Apache AGE (see module docstring)"
            )
        try:
            cls.conn = _connect()
        except psycopg2.OperationalError as e:
            raise unittest.SkipTest(
                f"Apache AGE unreachable at {HOST}:{PORT} ({type(e).__name__}) — skipping"
            ) from e
        cls.cfg = {
            "host": HOST,
            "port": PORT,
            "database": DATABASE,
            "user": USER,
            "password": PASSWORD,
            "graph": ONT_GRAPH,
        }
        cur = cls.conn.cursor()
        cur.execute(
            f"DROP SCHEMA IF EXISTS {ONT_SCHEMA} CASCADE;"
            f" CREATE SCHEMA {ONT_SCHEMA};"
            f" CREATE TABLE {ONT_SCHEMA}.companies (id bigserial PRIMARY KEY, name text NOT NULL);"
            f" CREATE TABLE {ONT_SCHEMA}.orders (id bigserial PRIMARY KEY,"
            f" company_id bigint REFERENCES {ONT_SCHEMA}.companies(id), total numeric);"
            f" CREATE TABLE {ONT_SCHEMA}.order_items (id bigserial PRIMARY KEY,"
            f" order_id bigint REFERENCES {ONT_SCHEMA}.orders(id), sku text);"
            f" INSERT INTO {ONT_SCHEMA}.companies (name) VALUES ('Acme');"
            f" INSERT INTO {ONT_SCHEMA}.orders (company_id, total) VALUES (1, 10);"
            f" INSERT INTO {ONT_SCHEMA}.order_items (order_id, sku) VALUES (1, 'X1');"
        )
        cur.execute(
            "DO $$ BEGIN PERFORM ag_catalog.drop_graph(%s, true);"
            " EXCEPTION WHEN undefined_object OR invalid_schema_name THEN NULL; END $$;",
            (ONT_GRAPH,),
        )
        cur.execute("SELECT * FROM ag_catalog.create_graph(%s)", (ONT_GRAPH,))
        cur.execute(
            f"SELECT * FROM cypher('{ONT_GRAPH}', $$"
            " CREATE (p:Person {name: 'Ada'}), (c:Company {name: 'Acme'}),"
            " (t:City {name: 'London'}), (p)-[:WORKS_AT]->(c), (c)-[:LOCATED_IN]->(t)"
            " $$) AS (v agtype)"
        )

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "conn", None) is not None:
            cur = cls.conn.cursor()
            try:
                cur.execute(f"DROP SCHEMA IF EXISTS {ONT_SCHEMA} CASCADE")
                cur.execute("SELECT ag_catalog.drop_graph(%s, true)", (ONT_GRAPH,))
            finally:
                cls.conn.close()

    def _fetch(self, sql, params=None):
        cur = self.conn.cursor()
        cur.execute(sql, params)
        return cur.fetchall()

    def test_ontology_reads_the_live_catalog(self):
        ont = app.ontology.build(self._fetch, ONT_GRAPH)
        tables = {f"{t['schema']}.{t['name']}": t for t in ont["tables"]}
        items = tables[f"{ONT_SCHEMA}.order_items"]
        self.assertEqual([c["name"] for c in items["columns"]], ["id", "order_id", "sku"])
        self.assertTrue(items["columns"][0]["pk"])
        # AGE label backing tables are excluded from the relational section
        self.assertNotIn(f"{ONT_GRAPH}.Person", tables)
        # FK chain order_items -> orders -> companies and its transitive closure
        self.assertIn(f"{ONT_SCHEMA}.order_items", [f["from"] for f in ont["foreign_keys"]])
        derived = {(d["from"], d["to"], d["depth"]) for d in ont["derived"]}
        self.assertIn((f"{ONT_SCHEMA}.order_items", f"{ONT_SCHEMA}.companies", 2), derived)
        g = ont["graph"]
        verts = {v["label"]: v for v in g["vertex_labels"]}
        self.assertEqual(verts["Person"]["count"], 1)
        self.assertIn("name", verts["Person"]["properties"])
        edges = {e["label"]: e for e in g["edge_labels"]}
        self.assertEqual(
            edges["WORKS_AT"]["connections"], [{"from": "Person", "to": "Company", "edges": 1}]
        )
        reach = {(r["from"], r["to"]): r for r in g["derived_reach"]}
        self.assertIn(("Person", "City"), reach)
        self.assertEqual(reach[("Person", "City")]["edges"], ["WORKS_AT", "LOCATED_IN"])

    def test_rendered_ontology_names_real_schema_objects(self):
        ont = app.ontology.build(self._fetch, ONT_GRAPH)
        text = "\n".join(app.ontology.render(ont))
        self.assertIn(f"{ONT_SCHEMA}.order_items.order_id -> {ONT_SCHEMA}.orders.id", text)
        self.assertIn("edge WORKS_AT: 1 edge, connects Person -> Company (1)", text)
        self.assertIn("Person => City (depth 2 via WORKS_AT -> LOCATED_IN)", text)

    def test_handler_cache_invalidates_on_ddl(self):
        app.SESSIONS.clear()
        app.ONTOLOGY_CACHE.clear()
        sess = app.Session()
        sess.conn = self.conn
        sess.cfg = dict(self.cfg)
        app.SESSIONS["ont-live-sid"] = sess
        h = object.__new__(app.Handler)

        class _H:
            def get(self, name, default=None):
                return "agev_sid=ont-live-sid" if name == "Cookie" else None

        h.headers = _H()
        h.sent = []
        h._send = lambda code, obj, *a, **kw: h.sent.append((code, obj))

        first = h._ai_ontology(ONT_GRAPH)
        self.assertFalse(first["cached"])
        self.assertIn("sku", str(first["ontology"]))
        second = h._ai_ontology(ONT_GRAPH)
        self.assertTrue(second["cached"])

        cur = self.conn.cursor()
        cur.execute(f"ALTER TABLE {ONT_SCHEMA}.order_items ADD COLUMN note text")
        third = h._ai_ontology(ONT_GRAPH)
        self.assertFalse(third["cached"], "DDL must invalidate the cached ontology")
        self.assertNotEqual(third["ontology"]["schema_hash"], first["ontology"]["schema_hash"])
        cols = [
            c["name"]
            for t in third["ontology"]["tables"]
            for c in t["columns"]
            if f"{t['schema']}.{t['name']}" == f"{ONT_SCHEMA}.order_items"
        ]
        self.assertIn("note", cols)
        cur.execute(f"ALTER TABLE {ONT_SCHEMA}.order_items DROP COLUMN note")
