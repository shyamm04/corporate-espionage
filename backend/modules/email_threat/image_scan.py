"""Validate uploaded image attachments and optionally inspect embedded text with local OCR."""
import base64
import binascii
import io
from typing import Dict, List

from PIL import Image, UnidentifiedImageError

MAX_IMAGE_BYTES = 4 * 1024 * 1024
MAX_IMAGE_PIXELS = 20_000_000
MAX_IMAGES = 3
ALLOWED_FORMATS = {"PNG", "JPEG", "WEBP"}


def scan_images(images: List[Dict[str, str]]) -> dict:
    """Validate images, detect face presence, and OCR locally without retaining images."""
    if len(images) > MAX_IMAGES:
        raise ValueError(f"Upload no more than {MAX_IMAGES} images at a time.")

    text_parts = []
    details = []
    ocr_available = True
    face_detection_available = True
    try:
        import pytesseract
    except ImportError:
        pytesseract = None
        ocr_available = False

    for item in images:
        filename = (item.get("filename") or "image").replace("\\", "/").split("/")[-1][:160]
        encoded = item.get("data", "")
        if not encoded or len(encoded) > ((MAX_IMAGE_BYTES + 2) // 3) * 4 + 8:
            raise ValueError(f"{filename}: image is empty or larger than 4 MB.")
        try:
            data = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError):
            raise ValueError(f"{filename}: image upload data is invalid.")
        if not data or len(data) > MAX_IMAGE_BYTES:
            raise ValueError(f"{filename}: image is empty or larger than 4 MB.")

        try:
            with Image.open(io.BytesIO(data)) as image:
                image_format = (image.format or "").upper()
                if image_format not in ALLOWED_FORMATS:
                    raise ValueError(f"{filename}: use a PNG, JPEG, or WEBP image.")
                width, height = image.size
                if width * height > MAX_IMAGE_PIXELS:
                    raise ValueError(f"{filename}: image dimensions exceed the 20-megapixel limit.")
                image.load()
                image_for_ocr = image.convert("RGB")
        except (UnidentifiedImageError, OSError, Image.DecompressionBombError):
            raise ValueError(f"{filename}: file is not a valid supported image.")

        extracted = ""
        status = "OCR unavailable; image validated only"
        if pytesseract is not None:
            try:
                extracted = pytesseract.image_to_string(image_for_ocr, timeout=4).strip()
                status = "Text scanned" if extracted else "No readable text found"
            except (pytesseract.TesseractNotFoundError, RuntimeError, OSError):
                ocr_available = False
                status = "OCR engine unavailable; image validated only"
        if extracted:
            text_parts.append(extracted)
        try:
            import cv2
            import numpy as np
            cascade = cv2.CascadeClassifier(
                cv2.data.haarcascades + "haarcascade_frontalface_default.xml")
            gray = np.asarray(image_for_ocr.convert("L"))
            faces = cascade.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=5,
                                             minSize=(30, 30))
            face_detection = {"status": "face_presence_detected" if len(faces) else "no_face_detected",
                              "face_count": len(faces)}
        except ImportError:
            face_detection_available = False
            face_detection = {"status": "unavailable", "face_count": None}
        except (cv2.error, OSError):
            face_detection_available = False
            face_detection = {"status": "unavailable", "face_count": None}
        details.append({"filename": filename, "format": image_format,
                        "width": width, "height": height, "status": status,
                        "text_found": bool(extracted), "face_detection": face_detection})

    return {
        "image_count": len(details),
        "ocr_available": ocr_available,
        "face_detection_available": face_detection_available,
        "face_detection_is_identification": False,
        "images": details,
        "extracted_text": "\n".join(text_parts),
        "embedded_url_count": 0,
    }
