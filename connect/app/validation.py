"""Input validation (pure functions, no framework dependency)."""
import re
from urllib.parse import urlparse

USERNAME_RE = re.compile(r"^[a-z0-9_]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")
HANDLE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
VISIBILITIES = ("private", "link", "public")


def validate_registration(email: str, username: str, password: str, confirm: str):
    errors: dict[str, str] = {}
    email = email.strip().lower()
    username = username.strip().lower()
    if len(email) > 254 or not EMAIL_RE.match(email):
        errors["email"] = "Enter a valid email address."
    if not USERNAME_RE.match(username):
        errors["username"] = "3-30 characters: lowercase letters, numbers, underscore."
    if len(password) < 10:
        errors["password"] = "Use at least 10 characters."
    elif len(password) > 128:
        errors["password"] = "Use at most 128 characters."
    elif password.lower() in {email, username} or password.isdigit() or password.isalpha():
        errors["password"] = "Mix letters with numbers or symbols."
    elif password != confirm:
        errors["confirm"] = "Passwords do not match."
    return {"email": email, "username": username}, errors


def normalize_url(value: str) -> str | None:
    value = value.strip()
    if not value:
        return ""
    if "://" not in value:
        # "javascript:..." / "data:..." look like a scheme; "example.com:8080" (port) does not.
        if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:(?!\d)", value):
            return None
        value = "https://" + value
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc or len(value) > 200:
        return None  # blocks javascript:, data:, etc.
    return value


def validate_profile(form: dict[str, str]):
    errors: dict[str, str] = {}
    clean: dict[str, str] = {}

    def text(field: str, label: str, max_len: int, required: bool = False):
        v = " ".join(form.get(field, "").split()) if field != "bio" else form.get(field, "").strip()
        if required and not v:
            errors[field] = f"{label} is required."
        elif len(v) > max_len:
            errors[field] = f"{label} must be at most {max_len} characters."
        clean[field] = v

    text("display_name", "Name", 60, required=True)
    text("headline", "Headline", 100)
    text("location", "Location", 80)
    text("bio", "About", 1000)

    url = normalize_url(form.get("website", ""))
    if url is None:
        errors["website"] = "Enter a valid http(s) URL."
    clean["website"] = url or ""

    for field in ("github", "twitter", "linkedin"):
        v = form.get(field, "").strip().lstrip("@")
        if v and not HANDLE_RE.match(v):
            errors[field] = "Enter just your handle (letters, numbers, . _ -)."
        clean[field] = v
    return clean, errors
