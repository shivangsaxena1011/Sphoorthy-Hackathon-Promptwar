import hashlib
import io
import os
from fastapi import HTTPException, status
from app.core.config import get_settings

settings = get_settings()

ALLOWED_MIME_MAGIC = {
    "application/pdf": [b"%PDF-"],
    "image/png": [b"\x89PNG\r\n\x1a\n"],
    "image/jpeg": [b"\xff\xd8\xff"],
}


def sanitize_filename(filename: str) -> str:
    base = os.path.basename(filename or "upload.bin")
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in base)[:120]


def validate_file_bytes(content: bytes, declared_mime: str) -> str:
    if len(content) == 0:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty")
    if len(content) > settings.MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum size of {settings.MAX_UPLOAD_BYTES // (1024 * 1024)} MB",
        )
    if declared_mime not in ALLOWED_MIME_MAGIC:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail=f"Unsupported file type: {declared_mime}. Allowed: PDF, PNG, JPEG",
        )
    signatures = ALLOWED_MIME_MAGIC[declared_mime]
    if not any(content.startswith(sig) for sig in signatures):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File signature does not match declared MIME type (possible spoofing)",
        )
    return hashlib.sha256(content).hexdigest()


def extract_text_from_upload(content: bytes, mime_type: str) -> tuple[str, str]:
    """
    Safely extracts text from PDF or Image bytes.
    Returns (extracted_text, extraction_status).
    """
    if mime_type == "application/pdf":
        try:
            import pdfplumber

            text_parts: list[str] = []
            with pdfplumber.open(io.BytesIO(content)) as pdf:
                for page in pdf.pages[:15]:  # Cap pages to prevent resource exhaustion
                    page_text = page.extract_text() or ""
                    if page_text.strip():
                        text_parts.append(page_text)
            extracted = "\n".join(text_parts).strip()
            return extracted, "completed" if extracted else "empty_text"
        except ImportError:
            return "", "pdf_extractor_unavailable"
        except Exception:
            return "", "extraction_failed"

    if mime_type in {"image/png", "image/jpeg"}:
        try:
            from PIL import Image
            import pytesseract

            img = Image.open(io.BytesIO(content))
            img.verify()
            img = Image.open(io.BytesIO(content))
            extracted = pytesseract.image_to_string(img).strip()
            return extracted, "completed" if extracted else "empty_text"
        except ImportError:
            return "", "ocr_unavailable"
        except Exception:
            return "", "ocr_unavailable_or_failed"

    return "", "unsupported"
