"""Safe avatar handling: validate, strip metadata, re-encode, store under random names."""
import io
import re
import secrets

from PIL import Image, ImageOps, UnidentifiedImageError

from .config import settings

Image.MAX_IMAGE_PIXELS = 25_000_000  # decompression-bomb guard
ALLOWED_FORMATS = {"JPEG", "PNG", "WEBP"}
AVATAR_SIZE = 512
_NAME_RE = re.compile(r"^[0-9a-f]{32}\.webp$")


class ImageError(ValueError):
    pass


def process_avatar(data: bytes) -> bytes:
    """Return a clean 512x512 WEBP. Re-encoding drops EXIF/GPS and any embedded payloads."""
    if not data:
        raise ImageError("The file is empty.")
    if len(data) > settings.max_avatar_bytes:
        raise ImageError("Image is too large (max 5 MB).")
    try:
        with Image.open(io.BytesIO(data)) as probe:
            if probe.format not in ALLOWED_FORMATS:
                raise ImageError("Use a JPG, PNG or WEBP image.")
            probe.verify()
        with Image.open(io.BytesIO(data)) as img:  # verify() invalidates the handle
            img = ImageOps.exif_transpose(img)
            img = img.convert("RGBA" if "A" in img.getbands() else "RGB")
            img = ImageOps.fit(img, (AVATAR_SIZE, AVATAR_SIZE), Image.LANCZOS)
            out = io.BytesIO()
            img.save(out, format="WEBP", quality=85)
            return out.getvalue()
    except ImageError:
        raise
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, SyntaxError, ValueError):
        raise ImageError("That file is not a valid image.")


def save_avatar(data: bytes) -> str:
    clean = process_avatar(data)
    name = secrets.token_hex(16) + ".webp"  # unguessable, never user-supplied
    (settings.avatar_dir / name).write_bytes(clean)
    return name


def delete_avatar(name: str | None) -> None:
    if name and _NAME_RE.match(name):  # path-traversal guard
        (settings.avatar_dir / name).unlink(missing_ok=True)
