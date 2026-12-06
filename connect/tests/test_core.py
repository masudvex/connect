"""Framework-independent tests: hashing, tokens, CSRF, rate limiting, validation, images."""
import io

import jwt
import pytest
from PIL import Image

from app import images, security
from app.config import settings
from app.validation import normalize_url, validate_profile, validate_registration


def test_password_hash_roundtrip():
    h = security.hash_password("correct horse 42")
    assert h.startswith("scrypt$")
    assert security.verify_password("correct horse 42", h)
    assert not security.verify_password("wrong", h)
    assert not security.verify_password("x", "garbage")


def test_password_hashes_are_salted():
    assert security.hash_password("same-password-1") != security.hash_password("same-password-1")


def test_session_token_roundtrip_and_tamper():
    t = security.create_session_token(7, 3)
    assert security.decode_session_token(t) == {"uid": 7, "tv": 3}
    assert security.decode_session_token(t[:-2] + "xx") is None
    assert security.decode_session_token("nonsense") is None


def test_alg_none_and_wrong_key_rejected():
    forged = jwt.encode({"sub": "1", "tv": 0, "exp": 9999999999}, "", algorithm="none")
    assert security.decode_session_token(forged) is None
    other = jwt.encode({"sub": "1", "tv": 0, "exp": 9999999999}, "x" * 40, algorithm="HS256")
    assert security.decode_session_token(other) is None


def test_expired_token_rejected():
    t = jwt.encode({"sub": "1", "tv": 0, "exp": 1}, settings.secret_key, algorithm="HS256")
    assert security.decode_session_token(t) is None


def test_csrf():
    assert security.csrf_ok("abc", "abc")
    assert not security.csrf_ok("abc", "abd")
    assert not security.csrf_ok(None, "abc")
    assert not security.csrf_ok("abc", "")


def test_rate_limiter_window():
    now = [0.0]
    rl = security.RateLimiter(3, 60, clock=lambda: now[0])
    for _ in range(3):
        assert not rl.blocked("k")
        rl.hit("k")
    assert rl.blocked("k")
    now[0] = 61
    assert not rl.blocked("k")
    rl.hit("k"); rl.reset("k")
    assert not rl.blocked("k")


def test_registration_validation():
    _, e = validate_registration("a@b.co", "alice_1", "longenough1", "longenough1")
    assert not e
    _, e = validate_registration("bad", "AL", "short", "short")
    assert {"email", "username", "password"} <= set(e)
    _, e = validate_registration("a@b.co", "alice", "longenough1", "different11")
    assert "confirm" in e
    _, e = validate_registration("a@b.co", "alice", "1234567890", "1234567890")
    assert "password" in e


@pytest.mark.parametrize("bad", ["javascript:alert(1)", "data:text/html,x", "ftp://x.com", "http://"])
def test_dangerous_urls_rejected(bad):
    assert normalize_url(bad) is None


def test_url_normalised():
    assert normalize_url("example.com") == "https://example.com"
    assert normalize_url("") == ""


def test_profile_validation():
    clean, e = validate_profile({"display_name": "  Ada   L ", "website": "ada.dev", "github": "@ada"})
    assert not e and clean["display_name"] == "Ada L" and clean["github"] == "ada"
    _, e = validate_profile({"display_name": ""})
    assert "display_name" in e
    _, e = validate_profile({"display_name": "x", "github": "../../etc"})
    assert "github" in e


def _img(fmt="PNG", size=(800, 400), exif=False):
    buf = io.BytesIO()
    Image.new("RGB", size, "red").save(buf, format=fmt)
    return buf.getvalue()


def test_avatar_normalised_to_square_webp():
    out = images.process_avatar(_img())
    im = Image.open(io.BytesIO(out))
    assert im.format == "WEBP" and im.size == (512, 512)


def test_avatar_rejects_non_images_and_wrong_formats():
    with pytest.raises(images.ImageError):
        images.process_avatar(b"<script>alert(1)</script>")
    with pytest.raises(images.ImageError):
        images.process_avatar(_img("GIF"))
    with pytest.raises(images.ImageError):
        images.process_avatar(b"")
    with pytest.raises(images.ImageError):
        images.process_avatar(b"\x89PNG\r\n\x1a\n" + b"0" * 100)  # truncated/corrupt


def test_avatar_too_large():
    with pytest.raises(images.ImageError):
        images.process_avatar(b"0" * (settings.max_avatar_bytes + 1))


def test_avatar_save_and_delete_and_traversal_guard():
    name = images.save_avatar(_img("JPEG"))
    path = settings.avatar_dir / name
    assert path.exists()
    images.delete_avatar(name)
    assert not path.exists()
    victim = settings.data_dir / "victim.txt"
    victim.write_text("keep")
    images.delete_avatar("../victim.txt")
    assert victim.exists()
