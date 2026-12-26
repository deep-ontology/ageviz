"""DAT-529: live Apache AGE integration test (skips cleanly without a server).

Enabled by AGEV_TEST_AGE=1. Points at 127.0.0.1:5432 by default, which is what
the CI service container maps. Locally, point it at any AGE server:

    AGEV_TEST_AGE=1 AGEV_TEST_PGPORT=15432 python -m unittest tests.test_age_integration -v

If AGEV_TEST_AGE is unset, or the server is unreachable, the module SKIPS —
never fails. CI sets the env var and additionally asserts the run was not
skipped, so a dead service container fails the job there.
"""

import os
import unittest

import psycopg2

import app

GRAPH = "demo"  # scripts/seed_graph.sql creates this graph
VERTEX_COUNT = 4
EDGE_COUNT = 3

HOST = os.environ.get("AGEV_TEST_PGHOST", "127.0.0.1")
PORT = int(os.environ.get("AGEV_TEST_PGPORT", "5432"))
DATABASE = os.environ.get("AGEV_TEST_PGDATABASE", "postgres")
USER = os.environ.get("AGEV_TEST_PGUSER", "postgres")
PASSWORD = os.environ.get("AGEV_TEST_PGPASSWORD", "postgres")


def _connect():
    """Connect through the repo's db layer (app.connect_db)."""
    return app.connect_db(
        {
            "host": HOST,
            "port": PORT,
            "database": DATABASE,
            "user": USER,
            "password": PASSWORD,
            "graph": GRAPH,
        }
    )


def _cypher(conn, query):
    """Run a Cypher statement through the AGE wrapper the app itself uses."""
    names, sql = app.build_query(query)
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM cypher('{GRAPH}', $$ {sql} $$) AS ({', '.join(f'{n} agtype' for n in names)})")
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
        # Idempotent re-seed: drop the demo graph if a previous run left it.
        cur.execute(
            "DO $$ BEGIN PERFORM ag_catalog.drop_graph('demo', true);"
            " EXCEPTION WHEN undefined_object OR invalid_schema_name THEN NULL; END $$;"
        )
        with open(os.path.join(os.path.dirname(__file__), "..", "scripts", "seed_graph.sql")) as f:
            cur.execute(f.read())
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
        self.assertEqual(sorted(p["properties"]["name"] for p in people),
                         ["Ada Lovelace", "Charles Babbage"])
