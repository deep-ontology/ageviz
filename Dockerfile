FROM python:3.12-slim

ARG AGEVIZ_VERSION=dev
LABEL org.opencontainers.image.title="AGEViz" \
      org.opencontainers.image.description="Graph viewer for Apache AGE" \
      org.opencontainers.image.version="${AGEVIZ_VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/deep-ontology/ageviz"

ENV PORT=8000 \
    AGEVIZ_VERSION=${AGEVIZ_VERSION} \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN pip install --no-cache-dir psycopg2-binary==2.9.9 argon2-cffi==25.1.0 bcrypt==5.1.0 cryptography==51.0.1 \
    && groupadd --system ageviz \
    && useradd --system --gid ageviz ageviz

COPY --chown=ageviz:ageviz app.py caps.py ontology.py index.html login.html ./

USER ageviz
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os,urllib.request,sys; r=urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8000')+'/healthz',timeout=3); sys.exit(0 if r.status==200 else 1)"

CMD ["python", "app.py"]
