# AGEViz database image — Apache AGE 1.6 + pgvector.
#
# Base is the official apache/age image (AGE 1.6.0 already compiled in); the
# only addition is pgvector, installed from the PGDG apt repository that the
# base image already ships sources for. Verified for Debian trixie:
#   PG16 base (release_PG16_1.6.0) -> PostgreSQL 16.10 + postgresql-16-pgvector 0.8.7-2.pgdg13+1
#   PG17 base (release_PG17_1.6.0) -> pass PG17_1.6.0 / PG_MAJOR=17
#
# Build:
#   docker build -t ageviz-db:PG16_1.6.0 db/
#   docker build --build-arg AGE_TAG=release_PG17_1.6.0 --build-arg PG_MAJOR=17 \
#                -t ageviz-db:PG17_1.6.0 db/

ARG AGE_TAG=release_PG16_1.6.0
FROM apache/age:${AGE_TAG}

ARG PG_MAJOR=16
ARG AGE_TAG
# Pinned for reproducible builds; `apt-cache policy postgresql-${PG_MAJOR}-pgvector`
# lists newer candidates (1.0.0-1.pgdg13+1 at the time of writing).
ARG PGVECTOR_VERSION=0.8.7-2.pgdg13+1

LABEL org.opencontainers.image.title="AGEViz DB (Apache AGE + pgvector)" \
      org.opencontainers.image.description="Apache AGE 1.6.0 with pgvector on PostgreSQL ${PG_MAJOR}" \
      org.opencontainers.image.base.name="apache/age:${AGE_TAG}" \
      org.opencontainers.image.source="https://github.com/deep-ontology/ageviz"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
         "postgresql-${PG_MAJOR}-pgvector=${PGVECTOR_VERSION}" \
    && rm -rf /var/lib/apt/lists/* \
    && test -f "/usr/lib/postgresql/${PG_MAJOR}/lib/vector.so" \
    && test -f "/usr/share/postgresql/${PG_MAJOR}/extension/vector.control"

# On first boot of a fresh data volume, enable pgvector alongside the AGE
# extension the base image already creates (db/00-create-extension-age.sql).
COPY 01-create-extension-vector.sql /docker-entrypoint-initdb.d/
