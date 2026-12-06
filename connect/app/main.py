import sqlite3
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import db, images, security
from .config import BASE_DIR, settings
from .validation import VISIBILITIES, validate_profile, validate_registration

SESSION_COOKIE = "connect_session"
CSRF_COOKIE = "connect_csrf"


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    yield


app = FastAPI(
    title="Connect",
    lifespan=lifespan,
    docs_url=None if settings.production else "/docs",
    redoc_url=None,
    openapi_url=None if settings.production else "/openapi.json",
)
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
app.mount("/media/avatars", StaticFiles(directory=settings.avatar_dir), name="avatars")
templates = Jinja2Templates(directory=BASE_DIR / "templates")  # autoescape on for .html

login_limiter = security.RateLimiter(limit=5, window_seconds=15 * 60)
register_limiter = security.RateLimiter(limit=10, window_seconds=60 * 60)


# ------------------------------------------------------------------ helpers
@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    h = response.headers
    h["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    )
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "same-origin"
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if settings.production:
        h["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    if request.url.path.startswith(("/dashboard", "/profile", "/login", "/register")):
        h["Cache-Control"] = "no-store"
    return response


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def get_current_user(request: Request, conn=Depends(db.get_db)):
    token = request.cookies.get(SESSION_COOKIE)
    claims = security.decode_session_token(token) if token else None
    if not claims:
        return None
    user = db.get_user(conn, claims["uid"])
    if not user or user["token_version"] != claims["tv"]:
        return None  # deleted user or revoked session
    return user


def require_user(user=Depends(get_current_user)):
    if not user:
        raise HTTPException(status_code=303, headers={"Location": "/login"})
    return user


def check_csrf(request: Request, form_token: str) -> None:
    if not security.csrf_ok(request.cookies.get(CSRF_COOKIE), form_token):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token.")


def render(request: Request, name: str, status: int = 200, user=None, **ctx):
    token = request.cookies.get(CSRF_COOKIE) or security.new_csrf_token()
    response = templates.TemplateResponse(
        request, name, {"user": user, "csrf_token": token, **ctx}, status_code=status
    )
    if request.cookies.get(CSRF_COOKIE) != token:
        response.set_cookie(
            CSRF_COOKIE, token, samesite="lax", secure=settings.cookie_secure, max_age=60 * 60 * 24 * 30
        )
    return response


def start_session(response, user) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        security.create_session_token(user["id"], user["token_version"]),
        max_age=settings.session_hours * 3600,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
    )


def base_url(request: Request) -> str:
    return str(request.base_url).rstrip("/")


# ------------------------------------------------------------------- pages
@app.get("/healthz", include_in_schema=False)
def healthz():
    return {"status": "ok"}


@app.get("/")
def home(request: Request, user=Depends(get_current_user)):
    if user:
        return RedirectResponse("/dashboard", status_code=303)
    return render(request, "home.html")


@app.get("/register")
def register_page(request: Request, user=Depends(get_current_user)):
    if user:
        return RedirectResponse("/dashboard", status_code=303)
    return render(request, "register.html", values={}, errors={})


@app.post("/register")
def register(
    request: Request,
    email: str = Form(...),
    username: str = Form(...),
    password: str = Form(...),
    confirm: str = Form(...),
    csrf_token: str = Form(""),
    conn=Depends(db.get_db),
):
    check_csrf(request, csrf_token)
    ip = client_ip(request)
    if register_limiter.blocked(ip):
        return render(request, "register.html", 429, values={}, errors={"form": "Too many sign-ups. Try later."})
    register_limiter.hit(ip)

    values, errors = validate_registration(email, username, password, confirm)
    if errors:
        return render(request, "register.html", 400, values=values, errors=errors)
    try:
        uid = db.create_user(conn, values["email"], values["username"], security.hash_password(password))
    except sqlite3.IntegrityError:
        conn.rollback()
        return render(
            request, "register.html", 400, values=values,
            errors={"form": "That email or username is already in use."},
        )
    conn.commit()
    response = RedirectResponse("/profile/edit", status_code=303)
    start_session(response, db.get_user(conn, uid))
    return response


@app.get("/login")
def login_page(request: Request, user=Depends(get_current_user)):
    if user:
        return RedirectResponse("/dashboard", status_code=303)
    return render(request, "login.html", error=None, email="")


@app.post("/login")
def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(""),
    conn=Depends(db.get_db),
):
    check_csrf(request, csrf_token)
    email = email.strip().lower()
    key = f"{client_ip(request)}|{email}"
    if login_limiter.blocked(key):
        return render(request, "login.html", 429, error="Too many attempts. Try again in 15 minutes.", email=email)

    user = db.get_user_by_email(conn, email)
    # Always run a hash verification so response time doesn't reveal whether the account exists.
    ok = security.verify_password(password, user["password_hash"] if user else security.DUMMY_HASH)
    if not user or not ok:
        login_limiter.hit(key)
        return render(request, "login.html", 401, error="Invalid email or password.", email=email)

    login_limiter.reset(key)
    response = RedirectResponse("/dashboard", status_code=303)
    start_session(response, user)
    return response


@app.post("/logout")
def logout(request: Request, csrf_token: str = Form(""), user=Depends(require_user), conn=Depends(db.get_db)):
    check_csrf(request, csrf_token)
    db.bump_token_version(conn, user["id"])  # revokes the token server-side, not just the cookie
    response = RedirectResponse("/", status_code=303)
    response.delete_cookie(SESSION_COOKIE)
    return response


@app.get("/dashboard")
def dashboard(request: Request, user=Depends(require_user), conn=Depends(db.get_db)):
    profile = db.get_profile(conn, user["id"])
    base = base_url(request)
    return render(
        request, "dashboard.html", user=user, profile=profile, is_owner=True,
        public_url=f"{base}/u/{profile['username']}", share_url=f"{base}/s/{profile['share_token']}",
    )


@app.get("/profile/edit")
def edit_page(request: Request, user=Depends(require_user), conn=Depends(db.get_db)):
    profile = db.get_profile(conn, user["id"])
    return render(request, "edit.html", user=user, profile=profile, values=dict(profile), errors={})


@app.post("/profile/edit")
def edit_profile(
    request: Request,
    display_name: str = Form(""),
    headline: str = Form(""),
    location: str = Form(""),
    bio: str = Form(""),
    website: str = Form(""),
    github: str = Form(""),
    twitter: str = Form(""),
    linkedin: str = Form(""),
    csrf_token: str = Form(""),
    avatar: UploadFile | None = File(None),
    user=Depends(require_user),
    conn=Depends(db.get_db),
):
    check_csrf(request, csrf_token)
    profile = db.get_profile(conn, user["id"])
    raw = dict(display_name=display_name, headline=headline, location=location, bio=bio,
               website=website, github=github, twitter=twitter, linkedin=linkedin)
    clean, errors = validate_profile(raw)

    new_avatar = None
    if avatar is not None and avatar.filename:
        try:
            data = avatar.file.read(settings.max_avatar_bytes + 1)
            new_avatar = images.save_avatar(data)
        except images.ImageError as exc:
            errors["avatar"] = str(exc)

    if errors:
        images.delete_avatar(new_avatar)
        return render(request, "edit.html", 400, user=user, profile=profile, values=raw, errors=errors)

    db.update_profile(conn, user["id"], clean)
    if new_avatar:
        images.delete_avatar(profile["avatar"])
        db.set_avatar(conn, user["id"], new_avatar)
    return RedirectResponse("/dashboard", status_code=303)


@app.post("/profile/avatar/delete")
def remove_avatar(request: Request, csrf_token: str = Form(""), user=Depends(require_user), conn=Depends(db.get_db)):
    check_csrf(request, csrf_token)
    profile = db.get_profile(conn, user["id"])
    images.delete_avatar(profile["avatar"])
    db.set_avatar(conn, user["id"], None)
    return RedirectResponse("/profile/edit", status_code=303)


@app.post("/profile/share")
def update_sharing(
    request: Request,
    visibility: str = Form(...),
    csrf_token: str = Form(""),
    user=Depends(require_user),
    conn=Depends(db.get_db),
):
    check_csrf(request, csrf_token)
    if visibility not in VISIBILITIES:
        raise HTTPException(status_code=400, detail="Invalid visibility.")
    db.set_visibility(conn, user["id"], visibility)
    return RedirectResponse("/dashboard", status_code=303)


@app.post("/profile/share/regenerate")
def regenerate_link(request: Request, csrf_token: str = Form(""), user=Depends(require_user), conn=Depends(db.get_db)):
    check_csrf(request, csrf_token)
    db.rotate_share_token(conn, user["id"])  # old link stops working immediately
    return RedirectResponse("/dashboard", status_code=303)


# ---------------------------------------------------------- viewing profiles
def _show(request: Request, profile, viewer, via_link: bool):
    is_owner = bool(viewer and viewer["id"] == profile["user_id"])
    response = render(request, "profile.html", user=viewer, profile=profile, is_owner=is_owner)
    if via_link or profile["visibility"] != "public":
        response.headers["X-Robots-Tag"] = "noindex, nofollow"  # keep link-only profiles out of search
    return response


@app.get("/u/{username}")
def public_profile(username: str, request: Request, viewer=Depends(get_current_user), conn=Depends(db.get_db)):
    profile = db.get_profile_by_username(conn, username.lower())
    owner = profile and viewer and viewer["id"] == profile["user_id"]
    if not profile or (profile["visibility"] != "public" and not owner):
        raise HTTPException(status_code=404, detail="Profile not found")  # 404, not 403: don't leak existence
    return _show(request, profile, viewer, via_link=False)


@app.get("/s/{token}")
def shared_profile(token: str, request: Request, viewer=Depends(get_current_user), conn=Depends(db.get_db)):
    profile = db.get_profile_by_token(conn, token)
    owner = profile and viewer and viewer["id"] == profile["user_id"]
    if not profile or (profile["visibility"] == "private" and not owner):
        raise HTTPException(status_code=404, detail="Profile not found")
    return _show(request, profile, viewer, via_link=True)


@app.exception_handler(404)
async def not_found(request: Request, exc):
    return render(request, "404.html", 404)


@app.exception_handler(403)
async def forbidden(request: Request, exc):
    return render(request, "404.html", 403, message="That request was rejected. Please reload the page and try again.")
