"""End-to-end tests. Require fastapi + httpx (pip install -r requirements.txt)."""
import io
import re

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402
from PIL import Image  # noqa: E402

from app.main import app, login_limiter, register_limiter  # noqa: E402


@pytest.fixture()
def client():
    login_limiter._hits.clear()
    register_limiter._hits.clear()
    with TestClient(app, follow_redirects=False) as c:
        yield c


def csrf(c: TestClient, path="/login") -> str:
    r = c.get(path)
    return re.search(r'name="csrf_token" value="([^"]+)"', r.text).group(1)


def signup(c, email="a@example.com", username="alice", pw="s3cure-pass-99"):
    t = csrf(c, "/register")
    return c.post("/register", data={"email": email, "username": username, "password": pw, "confirm": pw, "csrf_token": t})


def png():
    b = io.BytesIO()
    Image.new("RGB", (300, 300), "blue").save(b, "PNG")
    return b.getvalue()


def test_requires_login(client):
    r = client.get("/dashboard")
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_post_without_csrf_rejected(client):
    r = client.post("/login", data={"email": "a@b.co", "password": "x"})
    assert r.status_code == 403


def test_register_login_logout_flow(client):
    assert signup(client).status_code == 303
    assert client.get("/dashboard").status_code == 200
    old_cookie = client.cookies.get("connect_session")

    t = csrf(client, "/dashboard")
    assert client.post("/logout", data={"csrf_token": t}).status_code == 303
    client.cookies.set("connect_session", old_cookie)  # replay the stolen/old token
    assert client.get("/dashboard").status_code == 303  # revoked server-side


def test_cookie_flags(client):
    r = signup(client, "c@example.com", "carol")
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie


def test_wrong_password_and_rate_limit(client):
    signup(client, "d@example.com", "dave")
    client.cookies.clear()
    t = csrf(client)
    for _ in range(5):
        r = client.post("/login", data={"email": "d@example.com", "password": "nope", "csrf_token": t})
        assert r.status_code == 401
    r = client.post("/login", data={"email": "d@example.com", "password": "s3cure-pass-99", "csrf_token": t})
    assert r.status_code == 429


def test_duplicate_registration(client):
    signup(client, "e@example.com", "erin")
    client.cookies.clear()
    assert signup(client, "e@example.com", "erin2").status_code == 400


def test_sharing_visibility_and_token_rotation(client):
    signup(client, "f@example.com", "frank")
    dash = client.get("/dashboard").text
    t = csrf(client, "/dashboard")
    token = re.search(r"/s/([A-Za-z0-9_-]+)", dash)
    assert token is None  # private: no link shown yet

    anon = TestClient(app, follow_redirects=False)
    assert anon.get("/u/frank").status_code == 404

    client.post("/profile/share", data={"visibility": "link", "csrf_token": t})
    link = re.search(r"/s/([A-Za-z0-9_-]+)", client.get("/dashboard").text).group(1)
    r = anon.get(f"/s/{link}")
    assert r.status_code == 200 and "noindex" in r.headers["x-robots-tag"]
    assert anon.get("/u/frank").status_code == 404  # link-only is not publicly listed

    client.post("/profile/share", data={"visibility": "public", "csrf_token": t})
    assert anon.get("/u/frank").status_code == 200

    client.post("/profile/share/regenerate", data={"csrf_token": t})
    assert anon.get(f"/s/{link}").status_code == 404  # old link dead

    client.post("/profile/share", data={"visibility": "private", "csrf_token": t})
    assert anon.get("/u/frank").status_code == 404


def test_profile_edit_xss_escaped_and_avatar(client):
    signup(client, "g@example.com", "gina")
    t = csrf(client, "/profile/edit")
    r = client.post(
        "/profile/edit",
        data={"display_name": "<script>alert(1)</script>", "bio": "<img src=x onerror=alert(1)>",
              "website": "javascript:alert(1)", "csrf_token": t},
    )
    assert r.status_code == 400 and "valid http(s) URL" in r.text
    assert "<script>alert(1)</script>" not in r.text

    r = client.post(
        "/profile/edit",
        data={"display_name": "<b>Gina</b>", "website": "gina.dev", "csrf_token": t},
        files={"avatar": ("me.png", png(), "image/png")},
    )
    assert r.status_code == 303
    page = client.get("/dashboard").text
    assert "&lt;b&gt;Gina&lt;/b&gt;" in page and "<b>Gina</b>" not in page
    src = re.search(r'src="(/media/avatars/[0-9a-f]{32}\.webp)"', page).group(1)
    assert client.get(src).headers["content-type"] == "image/webp"


def test_non_image_upload_rejected(client):
    signup(client, "h@example.com", "hank")
    t = csrf(client, "/profile/edit")
    r = client.post("/profile/edit", data={"display_name": "Hank", "csrf_token": t},
                    files={"avatar": ("evil.png", b"<?php system($_GET[0]); ?>", "image/png")})
    assert r.status_code == 400 and "not a valid image" in r.text


def test_security_headers(client):
    r = client.get("/")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
