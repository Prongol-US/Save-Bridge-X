"""Local loopback HTTP server launching the bundled web workbench inside a native desktop app window.

Binds strictly to ``127.0.0.1`` (never exposed to the LAN) and serves the exact compiled
Connected Storage Workbench interface using Python's stdlib ``ThreadingHTTPServer``.
On Windows it opens Microsoft Edge (or Chrome) in ``--app=`` standalone window mode so it
behaves like a dedicated desktop app with zero browser tabs or URL bar.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from typing import Any
from urllib import parse as urlparse
import uuid
import webbrowser

from .save_packer import (
    SaveKeyRecord,
    create_key_record,
    empty_key_status,
    fetch_key_from_github,
    repack_save_blob,
    unpack_save_blob,
)
from .windows_xbox_bridge import (
    detect_windows_xbox_environment,
    parse_xbl_authorization_header,
    request_windows_wam_token,
)
from .xbox_client import (
    ConnectedStorageClient,
    DeviceCodePrompt,
    XboxAuthClient,
    XboxClientError,
    XboxPoPSigner,
    XboxSession,
    auto_pull_saves,
    auto_push_save,
    build_connected_storage_url,
    build_store_zip,
    diagnose_status,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
BACKUP_DIR = Path.cwd() / ".backups"
SESSION_TTL_SECONDS = 4 * 60 * 60
MAX_REQUEST_BYTES = 24 * 1024 * 1024
_SESSION_TOKEN_RE = re.compile(r"^[a-f0-9]{64}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_FILETIME_OFFSET_SECONDS = 11644473600
_TICKS_PER_SECOND = 10_000_000
_POLICY_BYTES = b"\x00\x00\x00\x01"


@dataclass
class _DesktopSession:
    token: str
    created_at: float
    expires_at: float
    xbox: XboxSession = field(default_factory=XboxSession)
    signer: XboxPoPSigner | None = None
    device_prompt: DeviceCodePrompt | None = None
    locks: dict[str, dict[str, Any]] = field(default_factory=dict)
    save_key: SaveKeyRecord | None = None

    @property
    def device_id(self) -> str:
        if self.signer is not None:
            return self.signer.device_id
        return "{CRYPTOGRAPHY-NOT-INSTALLED}"

    def public_summary(self) -> dict[str, Any]:
        return {
            "sessionActive": True,
            "serverClientIdConfigured": bool(
                os.environ.get("SAVE_BRIDGE_X_CLIENT_ID") or os.environ.get("XBOX_OAUTH_CLIENT_ID")
            ),
            "deviceId": self.device_id,
            "publicKeyCreatedAt": datetime.fromtimestamp(self.created_at, tz=timezone.utc).isoformat(),
            "hasMsaToken": bool(self.xbox.msa_access_token),
            "hasDeviceToken": bool(self.xbox.device_token),
            "hasUserToken": bool(self.xbox.user_token),
            "hasXstsToken": bool(self.xbox.xsts_token),
            "xuid": self.xbox.xuid,
            "gamertag": self.xbox.gamertag,
            "relyingParty": self.xbox.relying_party,
            "xstsExpiresAt": self.xbox.expires_at,
            "activeLocks": list(self.locks.values()),
        }


def _try_create_signer() -> XboxPoPSigner | None:
    try:
        return XboxPoPSigner()
    except XboxClientError:
        return None


def _build_signature_breakdown(
    signer: XboxPoPSigner,
    method: str,
    path_and_query: str,
    auth_header: str,
    body: bytes,
) -> dict[str, Any]:
    sig_b64 = signer.sign(method, path_and_query, auth_header, body)
    raw = base64.b64decode(sig_b64)
    ts_bytes = raw[4:12]
    raw_rs = raw[12:]
    filetime_int = int.from_bytes(ts_bytes, "big")
    payload_len = (
        len(_POLICY_BYTES) + 1
        + 8 + 1
        + len(method.upper().encode("utf-8")) + 1
        + len(path_and_query.encode("utf-8")) + 1
        + len(auth_header.encode("utf-8")) + 1
        + len(body) + 1
    )
    return {
        "headerValue": sig_b64,
        "policyHex": _POLICY_BYTES.hex().upper(),
        "filetime": str(filetime_int),
        "filetimeHex": ts_bytes.hex().upper(),
        "method": method.upper(),
        "pathAndQuery": path_and_query,
        "authHeaderLength": len(auth_header.encode("utf-8")),
        "bodyLength": len(body),
        "bodySha256": hashlib.sha256(body).hexdigest(),
        "payloadByteLength": payload_len,
        "rawSignatureBase64": base64.b64encode(raw_rs).decode("ascii"),
        "deviceId": signer.device_id,
        "publicKeyX": signer.jwk["x"],
        "publicKeyY": signer.jwk["y"],
    }


def _empty_signature_breakdown(method: str, path_and_query: str, body: bytes) -> dict[str, Any]:
    filetime_int = int((time.time() + _FILETIME_OFFSET_SECONDS) * _TICKS_PER_SECOND)
    return {
        "headerValue": "",
        "policyHex": _POLICY_BYTES.hex().upper(),
        "filetime": str(filetime_int),
        "filetimeHex": filetime_int.to_bytes(8, "big").hex().upper(),
        "method": method.upper(),
        "pathAndQuery": path_and_query,
        "authHeaderLength": 0,
        "bodyLength": len(body),
        "bodySha256": hashlib.sha256(body).hexdigest(),
        "payloadByteLength": 0,
        "rawSignatureBase64": "",
        "deviceId": "{CRYPTOGRAPHY-NOT-INSTALLED}",
        "publicKeyX": "",
        "publicKeyY": "",
    }


def _format_hex_preview(data: bytes, max_bytes: int = 512) -> str:
    chunk_all = data[:max_bytes]
    lines: list[str] = []
    for i in range(0, len(chunk_all), 16):
        part = chunk_all[i : i + 16]
        hex_str = " ".join(f"{b:02X}" for b in part).ljust(47)
        ascii_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in part)
        lines.append(f"{i:06X}  {hex_str}  {ascii_str}")
    if len(data) > max_bytes:
        lines.append(f"... ({len(data) - max_bytes} more bytes omitted from preview)")
    return "\n".join(lines)


class _BackupVault:
    def __init__(self, backup_dir: Path = BACKUP_DIR) -> None:
        self.backup_dir = backup_dir.resolve()
        self._lock = threading.Lock()

    def _ensure_dir(self) -> None:
        self.backup_dir.mkdir(parents=True, exist_ok=True)

    def _read_index(self) -> list[dict[str, Any]]:
        self._ensure_dir()
        idx = self.backup_dir / "index.json"
        if not idx.is_file():
            return []
        try:
            raw = json.loads(idx.read_text(encoding="utf-8"))
            return raw if isinstance(raw, list) else []
        except (OSError, json.JSONDecodeError):
            return []

    def _write_index(self, entries: list[dict[str, Any]]) -> None:
        self._ensure_dir()
        idx = self.backup_dir / "index.json"
        tmp = self.backup_dir / "index.json.tmp"
        tmp.write_text(json.dumps(entries, indent=2), encoding="utf-8")
        os.replace(tmp, idx)

    def list_entries(self) -> list[dict[str, Any]]:
        with self._lock:
            return self._read_index()

    def save(
        self,
        xuid: str,
        scid: str,
        method: str,
        subpath: str,
        payload: bytes,
        source_status: int | None,
    ) -> dict[str, Any]:
        with self._lock:
            self._ensure_dir()
            entry_id = str(uuid.uuid4())
            filename = f"{entry_id}.bin"
            target = (self.backup_dir / filename).resolve()
            if not target.is_relative_to(self.backup_dir):
                raise XboxClientError("Resolved backup path escaped backup directory.")
            tmp = target.with_suffix(".bin.tmp")
            tmp.write_bytes(payload)
            os.replace(tmp, target)
            entry = {
                "id": entry_id,
                "createdAt": datetime.now(timezone.utc).isoformat(),
                "xuid": xuid,
                "scid": scid,
                "method": method,
                "subpath": subpath or "(root)",
                "sizeBytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "sourceStatus": source_status,
                "filename": filename,
            }
            entries = self._read_index()
            entries.insert(0, entry)
            self._write_index(entries[:100])
            return entry

    def resolve_file(self, backup_id: str) -> tuple[dict[str, Any], Path] | None:
        if not _UUID_RE.match(backup_id):
            return None
        with self._lock:
            entries = self._read_index()
        match = next((e for e in entries if e.get("id") == backup_id), None)
        if not match:
            return None
        filename = Path(str(match.get("filename", ""))).name
        file_path = (self.backup_dir / filename).resolve()
        if not file_path.is_relative_to(self.backup_dir) or not file_path.is_file():
            return None
        return match, file_path


class _AppState:
    def __init__(self) -> None:
        self.sessions: dict[str, _DesktopSession] = {}
        self.sessions_lock = threading.Lock()
        self.vault = _BackupVault()

    def create_session(self) -> _DesktopSession:
        now = time.time()
        with self.sessions_lock:
            expired = [k for k, v in self.sessions.items() if v.expires_at <= now]
            for k in expired:
                self.sessions.pop(k, None)
            sess = _DesktopSession(
                token=secrets.token_hex(32),
                created_at=now,
                expires_at=now + SESSION_TTL_SECONDS,
                signer=_try_create_signer(),
            )
            self.sessions[sess.token] = sess
            return sess

    def get_session(self, token: str | None) -> _DesktopSession | None:
        if not token or not _SESSION_TOKEN_RE.match(token):
            return None
        now = time.time()
        with self.sessions_lock:
            sess = self.sessions.get(token)
            if sess is None or sess.expires_at <= now:
                self.sessions.pop(token, None)
                return None
            sess.expires_at = now + SESSION_TTL_SECONDS
            return sess

    def delete_session(self, token: str) -> None:
        with self.sessions_lock:
            self.sessions.pop(token, None)


def _make_handler(state: _AppState, static_dir: Path) -> type[BaseHTTPRequestHandler]:
    static_resolved = static_dir.resolve()

    class WorkbenchHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Silence default stdout logging (especially important under pythonw.exe)
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> dict[str, Any]:
            length_str = self.headers.get("Content-Length", "0")
            try:
                length = int(length_str)
            except ValueError as exc:
                raise XboxClientError("Invalid Content-Length header.") from exc
            if length < 0 or length > MAX_REQUEST_BYTES:
                raise XboxClientError("Request body exceeds size limit.")
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise XboxClientError("Request JSON body must be an object.")
            return data

        def _extract_bearer(self) -> str | None:
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                return None
            return auth[7:].strip()

        def _require_session(self) -> _DesktopSession | None:
            sess = state.get_session(self._extract_bearer())
            if sess is None:
                self._send_json(401, {"error": "Session missing or expired. Refresh the window to reinitialize."})
                return None
            return sess

        def _execute_storage(
            self,
            sess: _DesktopSession,
            method: str,
            xuid: str,
            scid: str,
            subpath: str,
            contract_version: str,
            pfn: str,
            if_match: str | None,
            content_type: str,
            body_bytes: bytes,
            skip_backup: bool = False,
        ) -> dict[str, Any]:
            full_url, path_and_query = build_connected_storage_url(xuid, scid, subpath)
            clean_sub = subpath.strip().lstrip("/")
            client = ConnectedStorageClient(
                sess.xbox,
                contract_version=contract_version or "107",
                pfn=pfn or None,
                signer=sess.signer,
            )

            backup_created: dict[str, Any] | None = None
            if not skip_backup and method in ("PUT", "DELETE") and clean_sub != "lock":
                try:
                    pre = client.request_storage("GET", scid, clean_sub, xuid=xuid)
                    if pre.ok:
                        backup_created = state.vault.save(
                            xuid, scid.lower(), f"PRE_{method}", clean_sub, pre.body, pre.status
                        )
                except XboxClientError:
                    pass

            started = time.perf_counter()
            resp = client.request_storage(
                method,
                scid,
                clean_sub,
                xuid=xuid,
                body=body_bytes,
                content_type=content_type or "application/octet-stream",
                if_match=if_match or None,
                confirm_write=True,
            )
            duration_ms = int((time.perf_counter() - started) * 1000)

            if method == "GET" and resp.ok and resp.body and clean_sub != "lock":
                backup_created = state.vault.save(
                    xuid, scid.lower(), "GET", clean_sub, resp.body, resp.status
                )

            auth_hdr = sess.xbox.authorization_header() if sess.xbox.is_authenticated else ""
            breakdown = (
                _build_signature_breakdown(sess.signer, method, path_and_query, auth_hdr, body_bytes)
                if sess.signer is not None
                else _empty_signature_breakdown(method, path_and_query, body_bytes)
            )

            ct = resp.response_headers.get("content-type", "").lower()
            preview = resp.body[:16384]
            looks_text = (
                "json" in ct or "text" in ct or "xml" in ct
                or (len(preview) > 0 and all(b in (9, 10, 13) or 32 <= b <= 126 for b in preview))
            )
            body_text = (
                preview.decode("utf-8", errors="replace")
                if looks_text
                else "(Binary payload — inspect Hex view or download snapshot)"
            )
            if looks_text and "json" in ct:
                try:
                    body_text = json.dumps(json.loads(body_text), indent=2)
                except json.JSONDecodeError:
                    pass

            try:
                status_text = HTTPStatus(resp.status).phrase
            except ValueError:
                status_text = ""

            return {
                "ok": resp.ok,
                "status": resp.status,
                "statusText": status_text,
                "durationMs": duration_ms,
                "url": full_url,
                "method": method,
                "requestHeaders": resp.request_headers_redacted,
                "responseHeaders": resp.response_headers,
                "etag": resp.etag,
                "bodyBytesLength": len(resp.body),
                "bodySha256": resp.body_sha256,
                "bodyTextPreview": body_text,
                "bodyHexPreview": _format_hex_preview(resp.body),
                "signatureBreakdown": breakdown,
                "backupCreated": backup_created,
                "diagnosis": diagnose_status(resp.status, method),
            }

        def _serve_static(self, req_path: str) -> None:
            clean = req_path.split("?", 1)[0].lstrip("/")
            candidate = (static_resolved / clean).resolve() if clean else (static_resolved / "index.html")
            if not candidate.is_relative_to(static_resolved) or not candidate.is_file():
                # SPA fallback for extensionless client routes
                candidate = static_resolved / "index.html"
            if not candidate.is_file():
                self._send_json(404, {"error": "Bundled web UI static assets not found."})
                return
            mime, _ = mimetypes.guess_type(str(candidate))
            raw = candidate.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mime or "application/octet-stream")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse.urlsplit(self.path)
            path = parsed.path

            if path == "/api/session/status":
                sess = self._require_session()
                if sess:
                    self._send_json(200, sess.public_summary())
                return

            if path == "/api/windows/xbox-status":
                if not self._require_session():
                    return
                self._send_json(200, detect_windows_xbox_environment().to_dict())
                return

            if path == "/api/keys/status":
                sess = self._require_session()
                if not sess:
                    return
                self._send_json(200, sess.save_key.public_status() if sess.save_key else empty_key_status())
                return

            if path == "/api/titles":
                sess = self._require_session()
                if not sess:
                    return
                try:
                    auth = XboxAuthClient(signer=sess.signer)
                    titles = auth.fetch_title_history(sess.xbox)
                    self._send_json(
                        200,
                        {
                            "titles": [
                                {
                                    "name": t.name,
                                    "titleId": t.title_id,
                                    "titleIdHex": t.title_id_hex,
                                    "scid": t.scid,
                                    "pfn": t.pfn,
                                    "devices": t.devices,
                                    "lastTimePlayed": None,
                                    "displayImage": None,
                                }
                                for t in titles
                            ]
                        },
                    )
                except XboxClientError as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/backups":
                if not self._require_session():
                    return
                self._send_json(200, {"backups": state.vault.list_entries()})
                return

            m = re.match(r"^/api/backups/([0-9a-fA-F-]{36})/download$", path)
            if m:
                if not self._require_session():
                    return
                found = state.vault.resolve_file(m.group(1))
                if not found:
                    self._send_json(404, {"error": "Backup snapshot not found."})
                    return
                entry, file_path = found
                safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", f"{entry['scid']}_{entry['id']}.bin")
                raw = file_path.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(raw)
                return

            if path.startswith("/api/"):
                self._send_json(404, {"error": "API route not found."})
                return

            self._serve_static(path)

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse.urlsplit(self.path).path

            if path == "/api/session/init":
                sess = state.create_session()
                self._send_json(200, {"sessionToken": sess.token, "summary": sess.public_summary()})
                return

            sess = self._require_session()
            if not sess:
                return

            try:
                body = self._read_json_body()
            except (XboxClientError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/auth/logout":
                state.delete_session(sess.token)
                self._send_json(200, {"ok": True})
                return

            if path == "/api/auth/device-code":
                try:
                    auth = XboxAuthClient(signer=sess.signer)
                    prompt = auth.start_device_code()
                    sess.device_prompt = prompt
                    self._send_json(
                        200,
                        {
                            "userCode": prompt.user_code,
                            "verificationUri": prompt.verification_uri,
                            "expiresIn": prompt.expires_in,
                            "interval": prompt.interval,
                            "message": prompt.message,
                        },
                    )
                except XboxClientError as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/auth/device-poll":
                if sess.device_prompt is None:
                    self._send_json(400, {"error": "No active device code flow found for this session."})
                    return
                try:
                    auth = XboxAuthClient(signer=sess.signer)
                    st = auth.poll_device_code_once(sess.device_prompt, sess.xbox)
                    if st == "authorized":
                        sess.device_prompt = None
                        self._send_json(200, {"status": "authorized", "summary": sess.public_summary()})
                    elif st == "authorization_pending":
                        self._send_json(
                            200,
                            {
                                "status": "pending",
                                "message": "Waiting for sign-in confirmation in your browser.",
                                "summary": sess.public_summary(),
                            },
                        )
                    else:
                        self._send_json(
                            200,
                            {
                                "status": "slow_down",
                                "message": "Microsoft asked to slow down polling.",
                                "summary": sess.public_summary(),
                            },
                        )
                except XboxClientError as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/auth/xsts":
                try:
                    auth = XboxAuthClient(signer=sess.signer)
                    rp = str(body.get("relyingParty") or "http://xboxlive.com")
                    sandbox = str(body.get("sandboxId") or "RETAIL")
                    prefix = "t=" if body.get("rpsPrefix") == "t=" else "d="
                    auth.exchange_for_xsts(sess.xbox, relying_party=rp, sandbox_id=sandbox, rps_prefix=prefix)
                    uhs = sess.xbox.uhs or ""
                    uhs_preview = f"{uhs[:6]}...{uhs[-4:]}" if len(uhs) >= 10 else uhs
                    self._send_json(
                        200,
                        {
                            "exchange": {
                                "relyingParty": sess.xbox.relying_party,
                                "xuid": sess.xbox.xuid or "unknown",
                                "gamertag": sess.xbox.gamertag,
                                "uhsPreview": uhs_preview,
                                "expiresAt": sess.xbox.expires_at,
                                "usedDeviceToken": bool(sess.xbox.device_token),
                            },
                            "summary": sess.public_summary(),
                        },
                    )
                except XboxClientError as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/auth/windows-wam":
                try:
                    access_token, user_name = request_windows_wam_token()
                    sess.xbox.msa_access_token = access_token
                    auth = XboxAuthClient(signer=sess.signer)
                    rp = str(body.get("relyingParty") or "http://xboxlive.com")
                    sandbox = str(body.get("sandboxId") or "RETAIL")
                    prefix = "t=" if body.get("rpsPrefix") == "t=" else "d="
                    auth.exchange_for_xsts(sess.xbox, relying_party=rp, sandbox_id=sandbox, rps_prefix=prefix)
                    uhs = sess.xbox.uhs or ""
                    uhs_preview = f"{uhs[:6]}...{uhs[-4:]}" if len(uhs) >= 10 else uhs
                    self._send_json(
                        200,
                        {
                            "account": user_name,
                            "exchange": {
                                "relyingParty": sess.xbox.relying_party,
                                "xuid": sess.xbox.xuid or "unknown",
                                "gamertag": sess.xbox.gamertag,
                                "uhsPreview": uhs_preview,
                                "expiresAt": sess.xbox.expires_at,
                                "usedDeviceToken": bool(sess.xbox.device_token),
                            },
                            "summary": sess.public_summary(),
                        },
                    )
                except XboxClientError as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/auth/import-xbl":
                try:
                    raw_header = str(body.get("authHeader") or "")
                    optional_xuid = str(body.get("xuid") or "").strip()
                    uhs, xsts_tok = parse_xbl_authorization_header(raw_header)

                    temp_sess = XboxSession(
                        xsts_token=xsts_tok,
                        uhs=uhs,
                        xuid=optional_xuid if re.match(r"^\d{1,20}$", optional_xuid) else None,
                    )
                    profile_ok = False
                    warning: str | None = None
                    try:
                        auth = XboxAuthClient(signer=sess.signer)
                        found_xuid, found_gtg = auth.fetch_my_profile(temp_sess)
                        if found_xuid:
                            temp_sess.xuid = found_xuid
                        if found_gtg:
                            temp_sess.gamertag = found_gtg
                        profile_ok = bool(found_xuid)
                    except XboxClientError as exc:
                        warning = f"Token imported, but profile lookup failed ({exc}). Enter your XUID manually if needed."

                    sess.xbox.uhs = temp_sess.uhs
                    sess.xbox.xsts_token = temp_sess.xsts_token
                    sess.xbox.relying_party = "imported-xbl3"
                    sess.xbox.expires_at = None
                    if temp_sess.xuid:
                        sess.xbox.xuid = temp_sess.xuid
                    if temp_sess.gamertag:
                        sess.xbox.gamertag = temp_sess.gamertag

                    uhs_preview = f"{uhs[:6]}...{uhs[-4:]}" if len(uhs) >= 10 else uhs
                    self._send_json(
                        200,
                        {
                            "imported": {
                                "xuid": sess.xbox.xuid,
                                "gamertag": sess.xbox.gamertag,
                                "uhsPreview": uhs_preview,
                                "profileLookupOk": profile_ok,
                                "warning": warning,
                            },
                            "summary": sess.public_summary(),
                        },
                    )
                except XboxClientError as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/storage/sign-preview":
                try:
                    method = str(body.get("method") or "GET").upper()
                    if method not in ("GET", "PUT", "DELETE"):
                        method = "GET"
                    xuid = str(body.get("xuid") or "").strip()
                    scid = str(body.get("scid") or "").strip()
                    subpath = str(body.get("subpath") or "")
                    b64 = str(body.get("bodyBase64") or "")
                    payload = base64.b64decode(b64) if b64 else b""
                    full_url, path_and_query = build_connected_storage_url(xuid, scid, subpath)
                    if sess.signer is None:
                        raise XboxClientError(
                            "ECDSA PoP signing requires 'cryptography'. Run: pip install cryptography"
                        )
                    auth_preview = sess.xbox.authorization_header() if sess.xbox.is_authenticated else ""
                    breakdown = _build_signature_breakdown(sess.signer, method, path_and_query, auth_preview, payload)
                    self._send_json(
                        200,
                        {
                            "targetUrl": full_url,
                            "pathAndQuery": path_and_query,
                            "signedWithActiveXsts": bool(auth_preview),
                            "breakdown": breakdown,
                        },
                    )
                except (XboxClientError, ValueError) as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/storage/lock":
                self._handle_lock(sess, body, "acquire")
                return

            if path == "/api/storage/request":
                try:
                    method = str(body.get("method") or "GET").upper()
                    if method not in ("GET", "PUT", "DELETE"):
                        raise XboxClientError("Only GET, PUT, and DELETE methods are permitted.")
                    b64 = str(body.get("bodyBase64") or "")
                    payload = base64.b64decode(b64) if b64 else b""
                    res = self._execute_storage(
                        sess,
                        method=method,
                        xuid=str(body.get("xuid") or "").strip(),
                        scid=str(body.get("scid") or "").strip(),
                        subpath=str(body.get("subpath") or ""),
                        contract_version=str(body.get("contractVersion") or "107").strip(),
                        pfn=str(body.get("pfn") or "").strip(),
                        if_match=str(body.get("ifMatch") or "").strip() or None,
                        content_type=str(body.get("contentType") or "application/octet-stream").strip(),
                        body_bytes=payload,
                    )
                    self._send_json(200, {"result": res, "summary": sess.public_summary()})
                except (XboxClientError, ValueError) as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/storage/auto-pull":
                try:
                    xuid = str(body.get("xuid") or sess.xbox.xuid or "").strip()
                    scid = str(body.get("scid") or "").strip()
                    pfn = str(body.get("pfn") or "").strip()
                    contract = str(body.get("contractVersion") or "107").strip() or "107"
                    client = ConnectedStorageClient(
                        sess.xbox,
                        contract_version=contract,
                        pfn=pfn or None,
                        signer=sess.signer,
                    )
                    report = auto_pull_saves(
                        client,
                        scid,
                        xuid=xuid,
                        pfn=pfn,
                        save_callback=state.vault.save,
                    )
                    self._send_json(200, {"report": report, "summary": sess.public_summary()})
                except (XboxClientError, ValueError) as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/storage/auto-pull-batch":
                try:
                    xuid = str(body.get("xuid") or sess.xbox.xuid or "").strip()
                    contract = str(body.get("contractVersion") or "107").strip() or "107"
                    raw_max = body.get("maxTitles", 10)
                    max_titles = max(1, min(int(raw_max), 15)) if isinstance(raw_max, (int, float)) else 10

                    targets: list[dict[str, str]] = []
                    raw_targets = body.get("targets")
                    if isinstance(raw_targets, list) and raw_targets:
                        for item in raw_targets:
                            if not isinstance(item, dict):
                                continue
                            t_scid = str(item.get("scid") or "").strip()
                            if not t_scid:
                                continue
                            targets.append(
                                {
                                    "name": str(item.get("name") or "Untitled").strip()[:140],
                                    "scid": t_scid,
                                    "pfn": str(item.get("pfn") or "").strip(),
                                }
                            )
                            if len(targets) >= max_titles:
                                break
                    else:
                        auth = XboxAuthClient(signer=sess.signer)
                        titles = auth.fetch_title_history(sess.xbox)
                        for t in titles:
                            if t.scid:
                                targets.append({"name": t.name, "scid": t.scid, "pfn": t.pfn or ""})
                                if len(targets) >= max_titles:
                                    break

                    if not targets:
                        self._send_json(400, {"error": "No titles with valid SCIDs were found to pull."})
                        return

                    results: list[dict[str, Any]] = []
                    total_files = 0
                    total_bytes = 0
                    for target in targets:
                        try:
                            client = ConnectedStorageClient(
                                sess.xbox,
                                contract_version=contract,
                                pfn=target["pfn"] or None,
                                signer=sess.signer,
                            )
                            report = auto_pull_saves(
                                client,
                                target["scid"],
                                xuid=xuid,
                                pfn=target["pfn"],
                                save_callback=state.vault.save,
                            )
                            total_files += int(report["filesDownloaded"])
                            total_bytes += int(report["totalBytes"])
                            results.append({**target, "report": report})
                        except XboxClientError as exc:
                            results.append({**target, "error": str(exc)})

                    self._send_json(
                        200,
                        {
                            "results": results,
                            "totalFiles": total_files,
                            "totalBytes": total_bytes,
                            "summary": sess.public_summary(),
                        },
                    )
                except (XboxClientError, ValueError) as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/backups/bundle":
                try:
                    raw_ids = body.get("backupIds")
                    if not isinstance(raw_ids, list) or not raw_ids:
                        self._send_json(400, {"error": "Provide at least one backupId to bundle."})
                        return
                    seen: set[str] = set()
                    unique_ids: list[str] = []
                    for rid in raw_ids:
                        if isinstance(rid, str):
                            clean_id = rid.strip()
                            if clean_id and clean_id not in seen:
                                seen.add(clean_id)
                                unique_ids.append(clean_id)
                                if len(unique_ids) >= 100:
                                    break

                    zip_entries: list[tuple[str, bytes]] = []
                    manifest_items: list[dict[str, Any]] = []
                    total_bytes = 0
                    max_bundle_bytes = 96 * 1024 * 1024

                    for bid in unique_ids:
                        found = state.vault.resolve_file(bid)
                        if not found:
                            continue
                        entry, file_path = found
                        data = file_path.read_bytes()
                        if total_bytes + len(data) > max_bundle_bytes:
                            break
                        total_bytes += len(data)

                        clean_scid = re.sub(r"[^a-zA-Z0-9-]", "_", str(entry["scid"]))
                        raw_sub = str(entry["subpath"])
                        clean_sub = (
                            "root_listing.bin"
                            if raw_sub == "(root)"
                            else re.sub(r"[^a-zA-Z0-9._\-/]", "_", raw_sub)
                        )
                        ext = ".meta" if entry["method"] in ("AUTO_LIST", "AUTO_MAP") else ""
                        archive_path = f"{clean_scid}/{str(entry['id'])[:8]}_{clean_sub.replace('/', '_')}{ext}"
                        zip_entries.append((archive_path, data))
                        manifest_items.append(
                            {
                                "archivePath": archive_path,
                                "backupId": entry["id"],
                                "scid": entry["scid"],
                                "subpath": entry["subpath"],
                                "method": entry["method"],
                                "sizeBytes": entry["sizeBytes"],
                                "sha256": entry["sha256"],
                                "createdAt": entry["createdAt"],
                            }
                        )

                    if not zip_entries:
                        self._send_json(404, {"error": "None of the requested backup snapshots were found on disk."})
                        return

                    raw_label = str(body.get("label") or "xbox-saves").strip()
                    safe_label = re.sub(r"[^a-zA-Z0-9._-]", "_", raw_label)[:64] or "xbox-saves"
                    manifest = {
                        "createdAt": datetime.now(timezone.utc).isoformat(),
                        "label": safe_label,
                        "fileCount": len(manifest_items),
                        "totalBytes": total_bytes,
                        "files": manifest_items,
                    }
                    zip_entries.insert(0, ("manifest.json", json.dumps(manifest, indent=2).encode("utf-8")))
                    zip_bytes = build_store_zip(zip_entries)

                    self.send_response(200)
                    self.send_header("Content-Type", "application/zip")
                    self.send_header("Content-Disposition", f'attachment; filename="{safe_label}.zip"')
                    self.send_header("Content-Length", str(len(zip_bytes)))
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    self.wfile.write(zip_bytes)
                except (XboxClientError, OSError, ValueError) as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/keys/import":
                try:
                    label = str(body.get("label") or "custom-key")
                    material = str(body.get("keyMaterial") or "")
                    rec = create_key_record(label, material, source="manual", source_host=None)
                    sess.save_key = rec
                    self._send_json(200, rec.public_status())
                except XboxClientError as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/keys/fetch":
                try:
                    url = str(body.get("url") or "")
                    label = str(body.get("label") or "").strip() or None
                    rec = fetch_key_from_github(url, label=label)
                    sess.save_key = rec
                    self._send_json(200, rec.public_status())
                except XboxClientError as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/packer/unpack":
                try:
                    raw_bytes: bytes | None = None
                    subpath = ""
                    bid = str(body.get("backupId") or "").strip()
                    b64 = str(body.get("dataBase64") or "").strip()
                    if bid:
                        found = state.vault.resolve_file(bid)
                        if not found:
                            self._send_json(404, {"error": "Backup snapshot not found."})
                            return
                        entry, file_path = found
                        raw_bytes = file_path.read_bytes()
                        subpath = "" if entry.get("subpath") == "(root)" else str(entry.get("subpath") or "")
                    elif b64:
                        raw_bytes = base64.b64decode(b64)
                    if raw_bytes is None:
                        self._send_json(400, {"error": "Provide either backupId or dataBase64 to unpack."})
                        return
                    if len(raw_bytes) > 24 * 1024 * 1024:
                        self._send_json(400, {"error": "Input exceeds 24 MB unpack limit."})
                        return
                    dec_raw = str(body.get("decryptMode") or "none")
                    dec_mode = dec_raw if dec_raw in ("aes-gcm", "aes-cbc") else "none"
                    iv_hex = str(body.get("ivHex") or "").strip() or None
                    out = unpack_save_blob(
                        raw_bytes,
                        decrypt_mode=dec_mode,
                        iv_hex=iv_hex,
                        key_record=sess.save_key,
                    )
                    out["subpath"] = subpath
                    self._send_json(200, out)
                except (XboxClientError, OSError, ValueError) as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/packer/repack":
                try:
                    raw_bytes: bytes | None = None
                    if isinstance(body.get("textPayload"), str):
                        raw_bytes = str(body["textPayload"]).encode("utf-8")
                    elif isinstance(body.get("dataBase64"), str):
                        raw_bytes = base64.b64decode(str(body["dataBase64"]))
                    if raw_bytes is None:
                        self._send_json(400, {"error": "Provide textPayload or dataBase64 to repack."})
                        return
                    if len(raw_bytes) > 24 * 1024 * 1024:
                        self._send_json(400, {"error": "Input exceeds 24 MB repack limit."})
                        return
                    enc_raw = str(body.get("encryptMode") or "none")
                    enc_mode = enc_raw if enc_raw in ("aes-gcm", "aes-cbc") else "none"
                    iv_hex = str(body.get("ivHex") or "").strip() or None
                    out = repack_save_blob(
                        raw_bytes,
                        compress_gzip=bool(body.get("compressGzip")),
                        encrypt_mode=enc_mode,
                        iv_hex=iv_hex,
                        key_record=sess.save_key,
                    )
                    self._send_json(
                        200,
                        {
                            "dataBase64": out["dataBase64"],
                            "sizeBytes": out["sizeBytes"],
                            "sha256": out["sha256"],
                            "ivHex": out["ivHex"],
                            "authTagHex": out["authTagHex"],
                            "notes": out["notes"],
                        },
                    )
                except (XboxClientError, ValueError) as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/storage/auto-push":
                try:
                    if body.get("confirmWrite") is not True:
                        self._send_json(
                            400,
                            {"error": "Explicit confirmation (confirmWrite: true) is required before pushing."},
                        )
                        return
                    xuid = str(body.get("xuid") or sess.xbox.xuid or "").strip()
                    scid = str(body.get("scid") or "").strip().lower()
                    subpath = str(body.get("subpath") or "").strip()
                    pfn = str(body.get("pfn") or "").strip()
                    contract = str(body.get("contractVersion") or "107").strip() or "107"
                    if_match = str(body.get("ifMatch") or "").strip() or None
                    content_type = str(body.get("contentType") or "application/octet-stream").strip()

                    raw_bytes: bytes | None = None
                    if isinstance(body.get("textPayload"), str):
                        raw_bytes = str(body["textPayload"]).encode("utf-8")
                    elif isinstance(body.get("dataBase64"), str):
                        raw_bytes = base64.b64decode(str(body["dataBase64"]))
                    if raw_bytes is None:
                        self._send_json(400, {"error": "Provide textPayload or dataBase64 to push."})
                        return
                    if len(raw_bytes) > 16 * 1024 * 1024:
                        self._send_json(400, {"error": "Payload exceeds 16 MB upload limit."})
                        return

                    enc_raw = str(body.get("encryptMode") or "none")
                    enc_mode = enc_raw if enc_raw in ("aes-gcm", "aes-cbc") else "none"
                    compress_gz = bool(body.get("compressGzip"))
                    iv_hex = str(body.get("ivHex") or "").strip() or None
                    pack_notes: list[str] = []
                    final_payload = raw_bytes
                    if compress_gz or enc_mode != "none":
                        packed = repack_save_blob(
                            raw_bytes,
                            compress_gzip=compress_gz,
                            encrypt_mode=enc_mode,
                            iv_hex=iv_hex,
                            key_record=sess.save_key,
                        )
                        final_payload = packed["payload"]
                        pack_notes = packed["notes"]

                    client = ConnectedStorageClient(
                        sess.xbox,
                        contract_version=contract,
                        pfn=pfn or None,
                        signer=sess.signer,
                    )
                    lock_key = f"{xuid}:{scid}"
                    held = sess.locks.get(lock_key)
                    report = auto_push_save(
                        client,
                        scid,
                        subpath,
                        final_payload,
                        xuid=xuid,
                        if_match=if_match,
                        content_type=content_type,
                        confirm_write=True,
                        already_locked=bool(held),
                        held_lock_etag=held.get("etag") if held else None,
                        save_callback=state.vault.save,
                    )
                    if report.get("lockReleased"):
                        sess.locks.pop(lock_key, None)
                    self._send_json(
                        200,
                        {"report": report, "packNotes": pack_notes, "summary": sess.public_summary()},
                    )
                except (XboxClientError, ValueError) as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            self._send_json(404, {"error": "API route not found."})

        def do_DELETE(self) -> None:  # noqa: N802
            path = urlparse.urlsplit(self.path).path
            if path == "/api/keys":
                sess = self._require_session()
                if not sess:
                    return
                sess.save_key = None
                self._send_json(200, empty_key_status())
                return
            if path != "/api/storage/lock":
                self._send_json(404, {"error": "API route not found."})
                return
            sess = self._require_session()
            if not sess:
                return
            try:
                body = self._read_json_body()
            except (XboxClientError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._handle_lock(sess, body, "release")

        def _handle_lock(self, sess: _DesktopSession, body: dict[str, Any], action: str) -> None:
            try:
                xuid = str(body.get("xuid") or "").strip()
                scid = str(body.get("scid") or "").strip().lower()
                contract = str(body.get("contractVersion") or "107").strip()
                pfn = str(body.get("pfn") or "").strip()
                if_match = str(body.get("ifMatch") or "").strip() or None
                method = "PUT" if action == "acquire" else "DELETE"
                res = self._execute_storage(
                    sess,
                    method=method,
                    xuid=xuid,
                    scid=scid,
                    subpath="lock",
                    contract_version=contract,
                    pfn=pfn,
                    if_match=if_match,
                    content_type="application/json",
                    body_bytes=b"",
                    skip_backup=True,
                )
                lock_key = f"{xuid}:{scid}"
                lock_state: dict[str, Any] | None = None
                if action == "acquire":
                    lock_state = {
                        "xuid": xuid,
                        "scid": scid,
                        "contractVersion": contract,
                        "pfn": pfn,
                        "etag": res["etag"] if res["ok"] else None,
                        "acquiredAt": datetime.now(timezone.utc).isoformat(),
                        "lastStatus": res["status"],
                        **({} if res["ok"] else {"lastError": res["diagnosis"]}),
                    }
                    if res["ok"]:
                        sess.locks[lock_key] = lock_state
                elif res["ok"] or res["status"] == 404:
                    sess.locks.pop(lock_key, None)

                self._send_json(
                    200,
                    {"result": res, "lockState": lock_state, "summary": sess.public_summary()},
                )
            except XboxClientError as exc:
                self._send_json(400, {"error": str(exc)})

    return WorkbenchHandler


def _find_app_browser() -> str | None:
    """Locate Microsoft Edge or Google Chrome so we can open a standalone ``--app=`` window."""
    candidates: list[str] = []
    if sys.platform == "win32":
        for env_key in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
            base = os.environ.get(env_key)
            if not base:
                continue
            candidates.append(str(Path(base) / "Microsoft" / "Edge" / "Application" / "msedge.exe"))
            candidates.append(str(Path(base) / "Google" / "Chrome" / "Application" / "chrome.exe"))
    for name in ("msedge", "microsoft-edge", "google-chrome", "chromium", "chrome"):
        found = shutil.which(name)
        if found:
            candidates.append(found)

    for exe in candidates:
        if exe and Path(exe).is_file():
            return exe
    return None


def launch_app_window(url: str) -> subprocess.Popen[bytes] | None:
    """Open ``url`` in a standalone Chromium app window (no tabs/URL bar), falling back to default browser."""
    exe = _find_app_browser()
    if exe:
        return subprocess.Popen(
            [exe, f"--app={url}", "--window-size=1320,840"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    webbrowser.open(url)
    return None


def create_server(port: int = 0, static_dir: Path = STATIC_DIR) -> ThreadingHTTPServer:
    state = _AppState()
    handler = _make_handler(state, static_dir)
    return ThreadingHTTPServer(("127.0.0.1", port), handler)


def run_desktop_app(*, port: int = 0, open_browser: bool = True) -> int:
    """Start the loopback server and launch the matching desktop window."""
    if not (STATIC_DIR / "index.html").is_file():
        print(f"Error: bundled UI not found at {STATIC_DIR}", file=sys.stderr)
        return 1

    server = create_server(port=port, static_dir=STATIC_DIR)
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}"
    print(f"Connected Storage Workbench running at {url}")

    proc: subprocess.Popen[bytes] | None = None
    if open_browser:
        proc = launch_app_window(url)

    def _watch_window() -> None:
        if proc is not None:
            proc.wait()
            # Keep server alive briefly if Edge hands off to an existing process (<2s exit)
            time.sleep(0.5)

    try:
        if proc is not None:
            threading.Thread(target=_watch_window, daemon=True).start()
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
