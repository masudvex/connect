# Connect

Build a profile (photo, name, bio, links) and share it with a secret link or publicly. FastAPI + SQLite + server-rendered pages.

## Run

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
# open http://127.0.0.1:8000
```

Tests: `pytest`

## Production

```bash
export CONNECT_ENV=production
export CONNECT_SECRET_KEY="$(python -c 'import secrets;print(secrets.token_urlsafe(64))')"
uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips='<proxy ip>'
```

Serve it behind HTTPS (Caddy, nginx, a cloud load balancer). Production mode makes cookies `Secure`, enables HSTS and
turns off `/docs`. Also cap request bodies (for example `client_max_body_size 6m` in nginx).

## Security

| Area | What is done |
|---|---|
| Passwords | scrypt (32 MiB, per-user salt), 10+ chars, constant-time compare, dummy hash for unknown emails |
| Sessions | HS256 JWT in an `HttpOnly`, `SameSite=Lax`, `Secure` (prod) cookie; algorithm pinned; expiry; logout bumps `token_version` so old tokens die server-side |
| CSRF | Double-submit token on every state-changing POST, plus SameSite |
| Brute force | 5 failed logins per IP+email per 15 min; 10 sign-ups per IP per hour |
| Injection | Parameterised SQL only; Jinja autoescape; `javascript:` URLs rejected; social links stored as handles |
| Uploads | Pillow validates, 5 MB and 25 MP caps, EXIF/GPS stripped by re-encoding to 512x512 WEBP, random filenames, path-traversal guard |
| Sharing | Private / link-only / public. Secret link has 192 bits of entropy and can be reset. Hidden profiles return 404 (no existence leak); link-only pages send `noindex` |
| Headers | CSP (no inline scripts or styles), `nosniff`, `X-Frame-Options: DENY`, Referrer-Policy, Permissions-Policy, `no-store` on auth pages |

## Known limits (worth upgrading before scaling)

- Rate limiting is in memory, so it is per process. Use Redis if you run several workers.
- No email verification or password reset yet; both need an email provider.
- SQLite is fine for one server; switch `app/db.py` to Postgres for more.
