"""Basic file validation before storing a reference image.

This checks file integrity and dimensions. It does not detect a face or prove
that the pictured person is the account holder.
"""

from io import BytesIO

from PIL import Image, UnidentifiedImageError

from app.errors import ApiError


MAX_PIXELS = 20_000_000
MIN_SIDE = 240


def validate_reference_photo(data: bytes, content_type: str) -> None:
    expected_format = "JPEG" if content_type == "image/jpeg" else "PNG"
    try:
        with Image.open(BytesIO(data)) as image:
            if image.format != expected_format:
                raise ValueError("File format does not match content type")
            width, height = image.size
            if width < MIN_SIDE or height < MIN_SIDE or width * height > MAX_PIXELS:
                raise ValueError("Unsupported image dimensions")
            image.verify()
        # verify() checks structure; load() also catches truncated pixel data.
        with Image.open(BytesIO(data)) as image:
            image.load()
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError) as exc:
        raise ApiError(
            422, "invalid_photo", "Invalid photo",
            "Provide a valid JPEG or PNG of at least 240×240 pixels.",
        ) from exc
