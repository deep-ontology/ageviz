# AGEViz on Kubernetes (DAT-556)

Kustomize manifests for the AGEViz viewer plus its Apache AGE + pgvector
database.

## Layout

- `base/` — namespace, viewer Deployment+Service (`ghcr.io/deep-ontology/ageviz`),
  DB Deployment+Service backed by a PVC, and the DB credential Secret.
- `overlays/dev/` — NodePort exposure for quick cluster testing.

The database image (`ghcr.io/deep-ontology/ageviz-db`) is built from
`db/Dockerfile` (DAT-565) — see `docs/db-image.md`. Until it is pushed to
GHCR, load it into your cluster manually (e.g. `kind load docker-image
ageviz-db:PG16_1.6.0`) and retag in an overlay.

## Deploy

```sh
kubectl apply -k deploy/overlays/dev
# or: kubectl apply -k deploy/base
```

The base Secret ships a placeholder password — patch it in an overlay
(`secretGenerator`) before deploying anywhere shared.

## Validate without deploying

```sh
kubectl kustomize deploy/base
kubectl apply --dry-run=client -k deploy/overlays/dev
```

## Security note (DAT-525)

The base Deployment sets no `AGEV_USERS_FILE`, so AGEViz boots in **open
mode** — anyone who can reach the Service (the dev overlay exposes a
NodePort) uses the viewer and the in-cluster database without login. See
[SECURITY.md](../SECURITY.md) ("Open mode" section) for the exact impact and
the fix (mount a users file, set `AGEV_USERS_FILE`, TLS proxy per
[docs/tls.md](../docs/tls.md), dedicated non-superuser DB role).
