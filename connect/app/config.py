import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


class Settings:
    def __init__(self) -> None:
        self.env = os.getenv("CONNECT_ENV", "development").lower()
        self.production = self.env == "production"
        self.data_dir = Path(os.getenv("CONNECT_DATA_DIR", str(BASE_DIR / "data")))
        self.avatar_dir = self.data_dir / "avatars"
        self.db_path = self.data_dir / "connect.db"
        self.cookie_secure = _bool(os.getenv("CONNECT_COOKIE_SECURE"), self.production)
        self.session_hours = int(os.getenv("CONNECT_SESSION_HOURS", "12"))
        self.max_avatar_bytes = 5 * 1024 * 1024

        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.avatar_dir.mkdir(parents=True, exist_ok=True)
        self.secret_key = self._load_secret()

    def _load_secret(self) -> str:
        key = os.getenv("CONNECT_SECRET_KEY")
        if key:
            if len(key) < 32:
                raise RuntimeError("CONNECT_SECRET_KEY must be at least 32 characters")
            return key
        if self.production:
            raise RuntimeError("CONNECT_SECRET_KEY is required when CONNECT_ENV=production")
        # Development convenience: generate once and persist (owner-only permissions).
        path = self.data_dir / ".secret_key"
        if not path.exists():
            path.write_text(secrets.token_urlsafe(64))
            path.chmod(0o600)
        return path.read_text().strip()


settings = Settings()
