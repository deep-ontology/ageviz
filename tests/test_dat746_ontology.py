"""DAT-746: schema ontology derived from the live PostgreSQL / AGE catalog.

The builder is pure against a ``fetch`` callable, so the unit tests drive it
with an in-memory fake of the catalog rows.  The handler tests drive the real
``Handler._ai_ontology`` / ``_ai_ontology_endpoint`` / ``_ai_query`` paths
through a fake psycopg2 connection, including the cache + fingerprint
invalidation that makes a DDL change rebuild before the next AI answer.
"""

import json
import re
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app  # noqa: E402
import ontology  # noqa: E402


def base_state():
    """A tiny catalog: companies <- orders <- order_items + an AGE graph."""
    return {
        "tables": [
            ("public", "companies", "r", "id", "bigint", True, True),
            ("public", "companies", "r", "name", "text", True, False),
            ("public", "orders", "r", "id", "bigint", True, True),
            ("public", "orders", "r", "company_id", "bigint", False, False),
            ("public", "order_items", "r", "id", "bigint", True, True),
            ("public", "order_items", "r", "order_id", "bigint", False, False),
            ("public", "order_items", "r", "sku", "text", False, False),
            ("demo", "Person", "r", "id", "graphid", True, True),
            ("demo", "Person", "r", "properties", "agtype", True, False),
        ],
        "fks": [
            (
                "public",
                "orders",
                "orders_company_id_fkey",
                ["company_id"],
                "public",
                "companies",
                ["id"],
            ),
            (
                "public",
                "order_items",
                "order_items_order_id_fkey",
                ["order_id"],
                "public",
                "orders",
                ["id"],
            ),
        ],
        "labels": [
            ("_ag_label_vertex", "v", "1", "demo", "_ag_label_vertex"),
            ("_ag_label_edge", "e", "2", "demo", "_ag_label_edge"),
            ("Person", "v", "3", "demo", "Person"),
            ("Company", "v", "4", "demo", "Company"),
            ("City", "v", "5", "demo", "City"),
            ("WORKS_AT", "e", "6", "demo", "WORKS_AT"),
            ("LOCATED_IN", "e", "7", "demo", "LOCATED_IN"),
        ],
        "label_rels": [
            ("demo", "_ag_label_vertex"),
            ("demo", "_ag_label_edge"),
            ("demo", "Person"),
            ("demo", "Company"),
            ("demo", "City"),
            ("demo", "WORKS_AT"),
            ("demo", "LOCATED_IN"),
        ],
        "counts": {
            "demo.Person": 2,
            "demo.Company": 1,
            "demo.City": 1,
            "demo.WORKS_AT": 2,
            "demo.LOCATED_IN": 1,
        },
        "props": {
            "demo.Person": [("name",)],
            "demo.Company": [("name",)],
            "demo.City": [("name",)],
            "demo.WORKS_AT": [],
            "demo.LOCATED_IN": [],
        },
        "edges": {
            "demo.WORKS_AT": [(3, 4, 2)],
            "demo.LOCATED_IN": [(4, 5, 1)],
        },
    }


def _table_in(sql):
    m = re.search(r'FROM "([^"]+)"\."([^"]+)"', sql)
    return f"{m.group(1)}.{m.group(2)}" if m else ""


def sql_fetch(state, sql, params=None):
    """Dispatch the module's real SQL strings to the fake catalog rows."""
    s = " ".join(sql.split())
    if "con.contype = 'f'" in s:
        return list(state["fks"])
    if "jsonb_object_keys" in s:
        return list(state["props"].get(_table_in(s), []))
    if "start_id::text::bigint" in s:
        return list(state["edges"].get(_table_in(s), []))
    if "SELECT count(*) FROM" in s:
        return [(state["counts"].get(_table_in(s)),)]
    if "||'.'||format_type" in s:
        return [(f"{n}.{t}.{c}.{ty}",) for n, t, _kind, c, ty, _nn, _pk in state["tables"]]
    if "a.attnotnull" in s:
        return list(state["tables"])
    if "SELECT l.name, l.kind::text FROM ag_catalog.ag_label l ORDER BY" in s:
        return [(r[0], r[1]) for r in state["labels"]]
    if "WHERE l.graph" in s:
        return list(state["labels"])
    if "ag_catalog.ag_label l" in s:
        return list(state["label_rels"])
    raise AssertionError("unexpected SQL in fake: " + s[:140])


def make_fetch(state):
    return lambda sql, params=None: sql_fetch(state, sql, params)


class FakeCursor:
    def __init__(self, conn):
        self.conn = conn
        self.rows = []

    def execute(self, sql, params=None):
        self.rows = sql_fetch(self.conn.state, sql, params)

    def fetchall(self):
        return self.rows


class FakeConn:
    def __init__(self, state):
        self.state = state
        self.closed = 0

    def cursor(self):
        return FakeCursor(self)

    def close(self):
        self.closed = 1


class _CookieHeaders:
    def __init__(self, sid):
        self.sid = sid

    def get(self, name, default=None):
        if name == "Cookie":
            return f"agev_sid={self.sid}"
        return None


CFG = {
    "host": "db-host",
    "port": 5432,
    "database": "demo",
    "user": "viewer",
    "password": "pw",
    "graph": "demo",
}


def _handler_with_session(conn):
    sess = app.Session()
    sess.conn = conn
    sess.cfg = dict(CFG)
    sid = "ont-sid-" + str(id(conn))
    app.SESSIONS[sid] = sess
    h = object.__new__(app.Handler)
    h.headers = _CookieHeaders(sid)
    h.sent = []
    h._send = lambda code, obj, *a, **kw: h.sent.append((code, obj))
    return h, sess


class TestOntologyBuild(unittest.TestCase):
    def setUp(self):
        self.state = base_state()
        self.ont = ontology.build(make_fetch(self.state), "demo")

    def test_tables_columns_pk_and_kind(self):
        names = [f"{t['schema']}.{t['name']}" for t in self.ont["tables"]]
        self.assertEqual(names, ["public.companies", "public.order_items", "public.orders"])
        companies = self.ont["tables"][0]
        self.assertEqual(companies["kind"], "table")
        self.assertEqual([c["name"] for c in companies["columns"]], ["id", "name"])
        self.assertTrue(companies["columns"][0]["pk"])
        self.assertEqual(companies["columns"][0]["type"], "bigint")

    def test_age_label_backing_tables_are_not_relational_tables(self):
        names = [f"{t['schema']}.{t['name']}" for t in self.ont["tables"]]
        self.assertNotIn("demo.Person", names)

    def test_foreign_keys_are_transitive_relationships(self):
        fks = self.ont["foreign_keys"]
        self.assertEqual(len(fks), 2)
        self.assertTrue(all(f["transitive"] for f in fks))
        self.assertTrue(all(f["rule"] == "depends_on" for f in fks))
        by_from = {f["from"]: f for f in fks}
        self.assertEqual(by_from["public.order_items"]["to"], "public.orders")
        self.assertEqual(by_from["public.orders"]["to"], "public.companies")

    def test_transitive_closure_reaches_two_hops(self):
        derived = self.ont["derived"]
        pair = [d for d in derived if d["from"] == "public.order_items"]
        self.assertEqual(len(pair), 1)
        self.assertEqual(pair[0]["to"], "public.companies")
        self.assertEqual(pair[0]["depth"], 2)
        self.assertEqual(pair[0]["nodes"], ["public.orders"])

    def test_closure_stops_at_max_depth_and_survives_cycles(self):
        edges = [
            ("a", "b", "depends_on"),
            ("b", "c", "depends_on"),
            ("c", "d", "depends_on"),
            ("d", "a", "depends_on"),
        ]
        got = ontology._closure(edges, 3, 50)
        keys = {(d["from"], d["to"], d["depth"]) for d in got}
        self.assertIn(("a", "c", 2), keys)
        self.assertIn(("a", "d", 3), keys)
        self.assertNotIn(("a", "a", 4), keys)  # a cycle never re-enters the start
        self.assertTrue(all(d["depth"] <= 3 for d in got))

    def test_graph_labels_counts_and_connections(self):
        g = self.ont["graph"]
        self.assertEqual(g["name"], "demo")
        self.assertEqual([v["label"] for v in g["vertex_labels"]], ["Person", "Company", "City"])
        self.assertEqual(g["vertex_labels"][0]["count"], 2)
        self.assertEqual(g["vertex_labels"][0]["properties"], ["name"])
        edges = {e["label"]: e for e in g["edge_labels"]}
        self.assertEqual(
            edges["WORKS_AT"]["connections"], [{"from": "Person", "to": "Company", "edges": 2}]
        )
        self.assertEqual(edges["LOCATED_IN"]["count"], 1)

    def test_graph_reachability_is_derived(self):
        reach = self.ont["graph"]["derived_reach"]
        self.assertEqual(len(reach), 1)
        self.assertEqual(reach[0]["from"], "Person")
        self.assertEqual(reach[0]["to"], "City")
        self.assertEqual(reach[0]["depth"], 2)
        self.assertEqual(reach[0]["edges"], ["WORKS_AT", "LOCATED_IN"])

    def test_no_age_catalog_still_builds_a_relational_ontology(self):
        def fetch(sql, params=None):
            if "FROM ag_catalog.ag_label" in sql:
                raise RuntimeError("relation ag_catalog.ag_label does not exist")
            return sql_fetch(self.state, sql, params)

        ont = ontology.build(fetch, "demo")
        self.assertIsNone(ont["graph"])
        self.assertTrue(ont["tables"])
        self.assertEqual(len(ont["foreign_keys"]), 2)

    def test_build_without_a_graph_name_skips_the_graph_section(self):
        ont = ontology.build(make_fetch(self.state), "")
        self.assertIsNone(ont["graph"])
        self.assertTrue(ont["tables"])

    def test_schema_hash_changes_when_the_schema_changes(self):
        before = ontology.build(make_fetch(self.state), "demo")["schema_hash"]
        self.state["tables"] = [r for r in self.state["tables"] if r[3] != "sku"]
        after = ontology.build(make_fetch(self.state), "demo")["schema_hash"]
        self.assertNotEqual(before, after)

    def test_fingerprint_changes_on_ddl_and_is_stable_otherwise(self):
        fetch = make_fetch(self.state)
        fp1 = ontology.fingerprint(fetch)
        fp2 = ontology.fingerprint(fetch)
        self.assertEqual(fp1, fp2)
        self.state["tables"].append(("public", "invoices", "r", "id", "bigint", True, True))
        self.assertNotEqual(ontology.fingerprint(fetch), fp1)


class TestOntologyRender(unittest.TestCase):
    def setUp(self):
        self.ont = ontology.build(make_fetch(base_state()), "demo")
        self.text = "\n".join(ontology.render(self.ont))

    def test_render_carries_the_sections_the_ai_needs(self):
        t = self.text
        self.assertIn("schema_hash=", t)
        self.assertIn("public.order_items (table): id bigint PK, order_id bigint, sku text", t)
        self.assertIn("public.order_items.order_id -> public.orders.id", t)
        self.assertIn("public.order_items => public.companies (depth 2 via public.orders)", t)
        self.assertIn("vertex Person: 2 nodes (property keys: name)", t)
        self.assertIn("edge WORKS_AT: 2 edges, connects Person -> Company (2)", t)
        self.assertIn("Person => City (depth 2 via WORKS_AT -> LOCATED_IN)", t)

    def test_render_respects_the_char_budget(self):
        lines = ontology.render(self.ont, budget=240)
        joined = "\n".join(lines)
        self.assertLessEqual(len(joined), 400)
        self.assertTrue(any("omitted: context budget" in ln for ln in lines))

    def test_render_of_empty_ontology_is_empty(self):
        self.assertEqual(ontology.render(None), [])
        self.assertEqual(ontology.render({}), [])

    def test_render_bounds_wide_tables(self):
        state = base_state()
        wide = [("public", "wide", "r", f"c{i}", "text", False, False) for i in range(40)]
        widest = [("public", "wide", "r", "id", "bigint", True, True)] + wide
        state["tables"] = widest
        state["fks"] = []
        ont = ontology.build(make_fetch(state), "")
        text = "\n".join(ontology.render(ont))
        self.assertIn("more columns)", text)
        self.assertNotIn("c39", text)

    def test_row_values_never_enter_the_ontology(self):
        # The fake only ever returns KEY names; assert nothing value-shaped leaked.
        self.assertNotIn("Ada", self.text)
        self.assertNotIn("Bletchley", self.text)


class TestOntologyHandler(unittest.TestCase):
    def setUp(self):
        app.SESSIONS.clear()
        app.ONTOLOGY_CACHE.clear()
        self.state = base_state()
        self.conn = FakeConn(self.state)

    def tearDown(self):
        app.SESSIONS.clear()
        app.ONTOLOGY_CACHE.clear()

    def test_no_session_means_no_ontology(self):
        h = object.__new__(app.Handler)
        h.headers = _CookieHeaders("missing-sid")
        h.sent = []
        h._send = lambda code, obj, *a, **kw: h.sent.append((code, obj))
        self.assertIsNone(h._ai_ontology("demo"))
        h._ai_ontology_endpoint("demo")
        self.assertEqual(h.sent[0][0], 400)

    def test_ontology_is_built_then_served_from_cache(self):
        h, _ = _handler_with_session(self.conn)
        first = h._ai_ontology("demo")
        self.assertFalse(first["cached"])
        self.assertFalse(first["stale"])
        second = h._ai_ontology("demo")
        self.assertTrue(second["cached"])
        self.assertEqual(second["ontology"]["schema_hash"], first["ontology"]["schema_hash"])
        self.assertGreaterEqual(second["age_s"], 0.0)

    def test_ddl_change_invalidates_the_cached_ontology(self):
        h, _ = _handler_with_session(self.conn)
        first = h._ai_ontology("demo")
        self.assertIn("sku", json.dumps(first["ontology"]))

        self.state["tables"] = [r for r in self.state["tables"] if r[3] != "sku"]
        nxt = h._ai_ontology("demo")
        self.assertFalse(nxt["cached"], "fingerprint change must force a rebuild")
        self.assertNotIn("sku", json.dumps(nxt["ontology"]))
        self.assertNotEqual(nxt["ontology"]["schema_hash"], first["ontology"]["schema_hash"])

    def test_refresh_flag_forces_a_rebuild(self):
        h, _ = _handler_with_session(self.conn)
        h._ai_ontology("demo")
        again = h._ai_ontology("demo", refresh=True)
        self.assertFalse(again["cached"])

    def test_rebuild_failure_returns_the_last_build_flagged_stale(self):
        h, _ = _handler_with_session(self.conn)
        h._ai_ontology("demo")

        def boom(sql, params=None):
            raise RuntimeError("connection lost")

        with mock.patch.object(app.Handler, "_fetch_all", side_effect=boom):
            res = h._ai_ontology("demo", refresh=True)
        self.assertTrue(res["stale"])
        self.assertTrue(res["cached"])
        self.assertTrue(res["ontology"]["tables"])

    def test_ontology_endpoint_payload(self):
        h, _ = _handler_with_session(self.conn)
        h._ai_ontology_endpoint("demo")
        code, body = h.sent[-1]
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])
        self.assertIn("schema_hash", body["ontology"])
        self.assertIn("cached", body)
        self.assertIn("age_s", body)
        self.assertFalse(body["stale"])

    def test_ai_query_prompt_carries_the_derived_ontology(self):
        h, _ = _handler_with_session(self.conn)
        seen = {}

        def fake_chat(messages, timeout=app.AI_TIMEOUT):
            seen["system"] = messages[0]["content"]
            return {"choices": [{"message": {"content": "MATCH (p:Person) RETURN p LIMIT 5"}}]}

        env = {"AGEVIZ_AI_KEY": "k", "AGEVIZ_AI_MODEL": "m"}
        with mock.patch.dict("os.environ", env, clear=True):
            with mock.patch.object(app, "_ai_chat", side_effect=fake_chat):
                h._ai_query({"ask": "how are Person nodes connected?", "graph": "demo"})
        code, body = h.sent[-1]
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])
        prompt = seen["system"]
        self.assertIn("Schema ontology (derived from the live PostgreSQL catalog", prompt)
        self.assertIn("public.order_items => public.companies (depth 2 via public.orders)", prompt)
        self.assertIn("edge WORKS_AT: 2 edges, connects Person -> Company", prompt)
        self.assertIn("Person => City", prompt)
        self.assertIn("depends_on*", prompt)

    def test_ai_query_without_a_connection_keeps_the_old_prompt(self):
        h = object.__new__(app.Handler)
        h.headers = _CookieHeaders("no-session")
        h.sent = []
        h._send = lambda code, obj, *a, **kw: h.sent.append((code, obj))
        seen = {}

        def fake_chat(messages, timeout=app.AI_TIMEOUT):
            seen["system"] = messages[0]["content"]
            return {"choices": [{"message": {"content": "MATCH (n) RETURN n LIMIT 1"}}]}

        env = {"AGEVIZ_AI_KEY": "k", "AGEVIZ_AI_MODEL": "m"}
        with mock.patch.dict("os.environ", env, clear=True):
            with mock.patch.object(app, "_ai_chat", side_effect=fake_chat):
                h._ai_query({"ask": "show nodes", "graph": "demo"})
        self.assertEqual(h.sent[-1][0], 200)
        self.assertNotIn("Schema ontology", seen["system"])

    def test_ttl_expiry_forces_a_rebuild(self):
        h, _ = _handler_with_session(self.conn)
        h._ai_ontology("demo")
        key = ("db-host", "demo", "demo")
        app.ONTOLOGY_CACHE[key]["built_at"] = time.time() - 10_000
        res = h._ai_ontology("demo")
        self.assertFalse(res["cached"])


if __name__ == "__main__":
    unittest.main()
