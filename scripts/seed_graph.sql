-- AGEViz demo seed. Runs only on first boot of a fresh age-data volume
-- (docker-entrypoint-initdb.d contract), so a plain CREATE GRAPH is safe.
CREATE EXTENSION IF NOT EXISTS age;
LOAD 'age';
SET search_path = ag_catalog, "$user", public;

DO $$
BEGIN
    PERFORM ag_catalog.create_graph('demo');
EXCEPTION
    WHEN duplicate_object THEN NULL;  -- graph already exists
END $$;

SELECT * FROM cypher('demo', $$
    CREATE (ada:Person {name: 'Ada Lovelace', born: 1815}),
           (charles:Person {name: 'Charles Babbage', born: 1791}),
           (notes:Work {title: 'Sketch of the Analytical Engine', year: 1843}),
           (eniac:Work {title: 'ENIAAC', year: 1946}),
           (ada)-[:WROTE]->(notes),
           (charles)-[:MENTORED]->(ada),
           (notes)-[:INSPIRED]->(eniac)
$$) AS (v agtype);
