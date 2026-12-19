-- DAT-565: enable pgvector in the initial database on first boot.
-- The base apache/age image creates the AGE extension in
-- 00-create-extension-age.sql; this adds vector next to it.
CREATE EXTENSION IF NOT EXISTS vector;
