# TLS in front of AGEViz

AGEViz's built-in HTTP server speaks plain HTTP (Python `http.server` — it is
not a hardened web server and it has no TLS support). Run it behind a TLS
terminating reverse proxy. Two supported patterns:

```sh
# quick local sanity check of the proxy patterns below
AGEV_USERS_FILE=/etc/ageviz/users.json PORT=8000 python app.py   # viewer on :8000, plain HTTP
```

The DAT-525 cookie hardening keys off `X-Forwarded-Proto`: when the proxy
sends `X-Forwarded-Proto: https`, every session cookie (`agev_auth`,
`agev_sid`, `agev_csrf`) carries the `Secure` flag (HttpOnly/SameSite=Lax are
always on; the CSRF cookie is readable by the JS by design).

## nginx

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name ageviz.example.com;

    ssl_certificate     /etc/nginx/certs/fullchain.pem;
    ssl_certificate_key /etc/nginx/certs/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    # DAT-525: reject oversized request bodies before they reach AGEViz
    client_max_body_size 1m;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        # DAT-525: makes AGEViz mark its cookies Secure
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 120s;
    }
}
```

## Caddy (automatic HTTPS)

```caddyfile
ageviz.example.com {
    reverse_proxy 127.0.0.1:8000
    request_body { max_size 1MB }
}
```

Caddy sets `X-Forwarded-Proto` automatically.

## What NOT to do

- **Do not expose the bare port** (docker `-p 8000:8000` on a shared host, the
  dev-overlay NodePort, a `LoadBalancer` without proxy protocol) on untrusted
  networks: TLS-in-front only protects the browser↔proxy leg — a direct port
  bypasses it (and the `Secure` flag means browsers will refuse to send the
  session cookies over plain HTTP, so a proxied-only exposure is the design).
  Keep AGEViz on a private interface: bind via firewall/docker networking, not
  app code (`0.0.0.0` is app-level; restrict at the proxy/firewall).
- **Do not point `proxy_pass` at a remote AGEViz over plain HTTP** across
  untrusted networks — keep AGEViz on `127.0.0.1` or a private interface
  reachable only by the proxy.

## Health checks

`/healthz` stays intentionally open (Docker/K8s probes) and leaks nothing;
`/api/health` requires auth and reports the session count. Probes should hit
`/healthz` only.
