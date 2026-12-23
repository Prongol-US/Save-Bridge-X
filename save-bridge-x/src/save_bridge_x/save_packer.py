"""In-memory save key manager (manual + allowlisted GitHub HTTPS fetch) and pack/unpack helper.

Security Notes:
- Never hardcodes encryption keys or game secrets.
- Key material stays strictly in memory per session and is never written to disk.
- Remote key fetches only permit HTTPS URLs on ``raw.githubusercontent.com``, ``github.com``,
  or ``api.github.com`` with a strict 256 KB response limit and redirect validation.
- GZIP decompression uses a 32 MB cap to prevent decompression bombs.
- Optional AES-GCM / AES-CBC transforms use the optional ``cryptography`` package.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import gzip
import hashlib
import io
import json
import os
import re
from typing import Any
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest

from .xbox_client import XboxClientError

ALLOWED_KEY_HOSTS = frozenset({"raw.githubusercontent.com", "github.com", "api.github.com"})
MAX_KEY_FETCH_BYTES = 256 * 1024
MAX_DECOMPRESS_BYTES = 32 * 1024 * 1024


@dataclass(frozen=True)
class SaveKeyRecord:
    """In-memory key entry (redacted in ``__repr__``)."""

    label: str
    source: str
    key_bytes: bytes
    bits: int
    fingerprint: str
    loaded_at: str
    source_host: str | None

    def __repr__(self) -> str:
        return f"SaveKeyRecord(label={self.label!r}, bits={self.bits}, fingerprint={self.fingerprint!r})"

    def public_status(self) -> dict[str, Any]:
        return {
            "loaded": True,
            "label": self.label,
            "source": self.source,
            "bits": self.bits,
            "fingerprint": self.fingerprint,
            "loadedAt": self.loaded_at,
            "sourceHost": self.source_host,
        }


def empty_key_status() -> dict[str, Any]:
    return {
        "loaded": False,
        "label": None,
        "source": None,
        "bits": None,
        "fingerprint": None,
        "loadedAt": None,
        "sourceHost": None,
    }


def validate_key_url(raw_url: str) -> urlparse.SplitResult:
    parsed = urlparse.urlsplit(raw_url.strip())
    if parsed.scheme != "https":
        raise XboxClientError("Only HTTPS key URLs are permitted.")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_KEY_HOSTS:
        raise XboxClientError(
            f"Key fetch host {host!r} is not allowed. Use raw.githubusercontent.com, github.com, or api.github.com."
        )
    return parsed


def normalize_key_bytes(raw: str | bytes) -> bytes:
    if isinstance(raw, bytes):
        if len(raw) not in (16, 24, 32):
            raise XboxClientError(f"Key must be 16, 24, or 32 bytes (got {len(raw)}).")
        return raw

    trimmed = raw.strip()
    if not trimmed:
        raise XboxClientError("Key material is empty.")

    if trimmed.startswith("{"):
        try:
            obj = json.loads(trimmed)
            if isinstance(obj, dict):
                for field in ("key", "saveKey", "hex", "base64"):
                    if isinstance(obj.get(field), str) and obj[field].strip():
                        return normalize_key_bytes(obj[field])
        except json.JSONDecodeError:
            pass

    clean_hex = re.sub(r"[\s:\-]", "", re.sub(r"^0x", "", trimmed, flags=re.IGNORECASE))
    if re.fullmatch(r"[0-9a-fA-F]+", clean_hex) and len(clean_hex) in (32, 48, 64):
        return bytes.fromhex(clean_hex)

    try:
        b64 = base64.b64decode(trimmed, validate=True)
        if len(b64) in (16, 24, 32):
            return b64
    except (ValueError, base64.binascii.Error):
        pass

    raise XboxClientError("Key must be 128/192/256-bit encoded as hex (32/48/64 chars) or Base64.")


def create_key_record(
    label: str,
    material: str | bytes,
    *,
    source: str = "manual",
    source_host: str | None = None,
) -> SaveKeyRecord:
    key_bytes = normalize_key_bytes(material)
    return SaveKeyRecord(
        label=label.strip()[:64] or "custom-key",
        source=source,
        key_bytes=key_bytes,
        bits=len(key_bytes) * 8,
        fingerprint=hashlib.sha256(key_bytes).hexdigest()[:16],
        loaded_at=datetime.now(timezone.utc).isoformat(),
        source_host=source_host,
    )


def fetch_key_from_github(raw_url: str, label: str | None = None) -> SaveKeyRecord:
    parsed = validate_key_url(raw_url)
    url = raw_url.strip()

    class _NoRedirect(urlrequest.HTTPRedirectHandler):
        def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
            return None

    opener = urlrequest.build_opener(_NoRedirect)
    req = urlrequest.Request(
        url,
        headers={"Accept": "application/json, text/plain, application/octet-stream"},
        method="GET",
    )
    try:
        with opener.open(req, timeout=15) as resp:
            data = resp.read(MAX_KEY_FETCH_BYTES + 1)
    except urlerror.HTTPError as exc:
        if 300 <= exc.code < 400 and exc.headers.get("Location"):
            next_url = urlparse.urljoin(url, exc.headers["Location"])
            validate_key_url(next_url)
            with opener.open(urlrequest.Request(next_url, method="GET"), timeout=15) as resp2:
                data = resp2.read(MAX_KEY_FETCH_BYTES + 1)
                parsed = urlparse.urlsplit(next_url)
        else:
            raise XboxClientError(f"Key fetch failed (HTTP {exc.code}).") from exc
    except urlerror.URLError as exc:
        raise XboxClientError(f"Network error fetching key: {exc.reason}") from exc

    if not data or len(data) > MAX_KEY_FETCH_BYTES:
        raise XboxClientError("Fetched key file is empty or exceeds the 256 KB limit.")

    material: str | bytes = data if len(data) in (16, 24, 32) else data.decode("utf-8", errors="replace").strip()
    fallback_label = parsed.path.rsplit("/", 1)[-1] or "github-key"
    return create_key_record(
        label or fallback_label,
        material,
        source="github",
        source_host=(parsed.hostname or "").lower(),
    )


def detect_blob_format(data: bytes) -> str:
    if not data:
        return "empty"
    if len(data) >= 4 and data[:3] in (b"PK\x03", b"PK\x05"):
        return "zip"
    if len(data) >= 2 and data[:2] == b"\x1f\x8b":
        return "gzip"
    head = data[:64].decode("utf-8", errors="ignore").lstrip()
    if head.startswith(("{", "[")):
        return "json"
    if head.startswith("<"):
        return "xml"
    return "binary"


def _looks_editable_utf8(data: bytes) -> bool:
    if not data:
        return True
    if len(data) > 2 * 1024 * 1024:
        return False
    sample = data[:4096]
    if b"\x00" in sample:
        return False
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126)
    return printable / len(sample) >= 0.85


def _decompress_gzip_bounded(data: bytes) -> bytes:
    with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as gz:
        out = gz.read(MAX_DECOMPRESS_BYTES + 1)
    if len(out) > MAX_DECOMPRESS_BYTES:
        raise XboxClientError("Decompressed save exceeds 32 MB safety limit.")
    return out


def unpack_save_blob(
    data: bytes,
    *,
    decrypt_mode: str = "none",
    iv_hex: str | None = None,
    key_record: SaveKeyRecord | None = None,
) -> dict[str, Any]:
    working = data
    original_format = detect_blob_format(working)
    notes: list[str] = []
    was_decrypted = False
    was_decompressed = False

    if decrypt_mode in ("aes-gcm", "aes-cbc"):
        if key_record is None:
            raise XboxClientError("Load a save key first before decrypting.")
        try:
            from cryptography.hazmat.primitives import padding
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:
            raise XboxClientError(
                "AES decryption requires the optional 'cryptography' package. "
                "Install it with: pip install 'save-bridge-x[xbox]'"
            ) from exc

        explicit_iv = bytes.fromhex(iv_hex.strip()) if iv_hex and iv_hex.strip() else None
        if decrypt_mode == "aes-gcm":
            iv = explicit_iv if explicit_iv is not None else working[:12]
            rest = working if explicit_iv is not None else working[12:]
            if len(iv) != 12 or len(rest) < 16:
                raise XboxClientError("AES-GCM input is too short (need 12-byte IV + ciphertext + 16-byte tag).")
            working = AESGCM(key_record.key_bytes).decrypt(iv, rest, None)
            was_decrypted = True
            notes.append(f"Decrypted with AES-{key_record.bits}-GCM (key {key_record.fingerprint}).")
        else:
            iv = explicit_iv if explicit_iv is not None else working[:16]
            ct = working if explicit_iv is not None else working[16:]
            if len(iv) != 16 or not ct or len(ct) % 16 != 0:
                raise XboxClientError("AES-CBC input must have a 16-byte IV and block-aligned ciphertext.")
            dec = Cipher(algorithms.AES(key_record.key_bytes), modes.CBC(iv)).decryptor()
            padded = dec.update(ct) + dec.finalize()
            unpadder = padding.PKCS7(128).unpadder()
            working = unpadder.update(padded) + unpadder.finalize()
            was_decrypted = True
            notes.append(f"Decrypted with AES-{key_record.bits}-CBC (key {key_record.fingerprint}).")

    if detect_blob_format(working) == "gzip":
        working = _decompress_gzip_bounded(working)
        was_decompressed = True
        notes.append("Decompressed GZIP container automatically.")

    detected = detect_blob_format(working)
    editable = _looks_editable_utf8(working)
    text_preview = (
        working.decode("utf-8", errors="replace")
        if editable
        else "(Binary payload — download to edit externally or upload a modified .bin file.)"
    )
    if editable and detected == "json":
        try:
            text_preview = json.dumps(json.loads(text_preview), indent=2)
        except json.JSONDecodeError:
            pass

    return {
        "originalFormat": original_format,
        "detectedFormat": detected,
        "wasDecompressed": was_decompressed,
        "wasDecrypted": was_decrypted,
        "sizeBytes": len(working),
        "sha256": hashlib.sha256(working).hexdigest(),
        "isEditableText": editable,
        "textPreview": text_preview,
        "dataBase64": base64.b64encode(working).decode("ascii"),
        "notes": notes,
    }


def repack_save_blob(
    data: bytes,
    *,
    compress_gzip: bool = False,
    encrypt_mode: str = "none",
    iv_hex: str | None = None,
    key_record: SaveKeyRecord | None = None,
) -> dict[str, Any]:
    working = data
    notes: list[str] = []
    out_iv_hex: str | None = None
    out_tag_hex: str | None = None

    if compress_gzip:
        working = gzip.compress(working)
        notes.append("Compressed payload with GZIP.")

    if encrypt_mode in ("aes-gcm", "aes-cbc"):
        if key_record is None:
            raise XboxClientError("Load a save key first before encrypting.")
        try:
            from cryptography.hazmat.primitives import padding
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:
            raise XboxClientError(
                "AES encryption requires the optional 'cryptography' package. "
                "Install it with: pip install 'save-bridge-x[xbox]'"
            ) from exc

        if encrypt_mode == "aes-gcm":
            iv = bytes.fromhex(iv_hex.strip()) if iv_hex and iv_hex.strip() else os.urandom(12)
            if len(iv) != 12:
                raise XboxClientError("AES-GCM IV must be 12 bytes (24 hex chars).")
            ct_and_tag = AESGCM(key_record.key_bytes).encrypt(iv, working, None)
            working = iv + ct_and_tag
            out_iv_hex = iv.hex()
            out_tag_hex = ct_and_tag[-16:].hex()
            notes.append(f"Encrypted with AES-{key_record.bits}-GCM (key {key_record.fingerprint}).")
        else:
            iv = bytes.fromhex(iv_hex.strip()) if iv_hex and iv_hex.strip() else os.urandom(16)
            if len(iv) != 16:
                raise XboxClientError("AES-CBC IV must be 16 bytes (32 hex chars).")
            padder = padding.PKCS7(128).padder()
            padded = padder.update(working) + padder.finalize()
            enc = Cipher(algorithms.AES(key_record.key_bytes), modes.CBC(iv)).encryptor()
            working = iv + enc.update(padded) + enc.finalize()
            out_iv_hex = iv.hex()
            notes.append(f"Encrypted with AES-{key_record.bits}-CBC (key {key_record.fingerprint}).")

    return {
        "payload": working,
        "dataBase64": base64.b64encode(working).decode("ascii"),
        "sizeBytes": len(working),
        "sha256": hashlib.sha256(working).hexdigest(),
        "ivHex": out_iv_hex,
        "authTagHex": out_tag_hex,
        "notes": notes,
    }
