"""Xbox Live authentication (Device Code -> XASU -> XSTS) and Connected Storage REST client.

Security & Protocol Notes:
- Never hardcode secrets, tokens, or OAuth client IDs. Read client IDs from environment
  variables (``SAVE_BRIDGE_X_CLIENT_ID`` or ``XBOX_OAUTH_CLIENT_ID``).
- Tokens are redacted in ``__repr__`` and helper methods so credentials do not leak into logs.
- All mutating Connected Storage requests (PUT/DELETE/POST/PATCH) require ``confirm_write=True``
  to prevent accidental cloud save overwrites.
- **Retail title restriction (HTTP 403):** Microsoft does not expose a public third-party API
  to impersonate an arbitrary retail title's save session. Consumer XSTS tokens typically work
  against ``titlehub.xboxlive.com``, whereas ``titlestorage.xboxlive.com/connectedstorage/...``
  writes often enforce title-scoped, device, or sandbox claims and return ``403 Forbidden``
  for restricted or console-only titles.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import base64
import hashlib
import io
import json
import os
import re
import time
from typing import Any, Iterator
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest
import uuid
import zipfile

ALLOWED_HOSTS = frozenset(
    {
        "login.microsoftonline.com",
        "device.auth.xboxlive.com",
        "user.auth.xboxlive.com",
        "xsts.auth.xboxlive.com",
        "profile.xboxlive.com",
        "titlehub.xboxlive.com",
        "titlestorage.xboxlive.com",
    }
)
ALLOWED_RELYING_PARTIES = frozenset(
    {
        "http://xboxlive.com",
        "https://xboxlive.com",
        "http://titlestorage.xboxlive.com",
    }
)
MUTATING_METHODS = frozenset({"PUT", "POST", "PATCH", "DELETE"})

_XUID_RE = re.compile(r"^\d{1,20}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_CONTRACT_RE = re.compile(r"^\d{1,5}$")
_SUBPATH_SAFE_RE = re.compile(r"^[a-zA-Z0-9/_\-.~(),=%&?]+$")
_FILETIME_OFFSET_SECONDS = 11644473600
_TICKS_PER_SECOND = 10_000_000
_POLICY_BYTES = b"\x00\x00\x00\x01"


class XboxClientError(RuntimeError):
    """Raised on validation, authentication, signing, or outbound HTTP errors."""


class WriteConfirmationError(XboxClientError):
    """Raised when a mutating Connected Storage call is attempted without explicit confirmation."""


@dataclass(frozen=True)
class HttpResponseData:
    """Minimal HTTP response envelope used by the injectable transport layer."""

    status: int
    headers: dict[str, str]
    body: bytes

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> dict[str, object]:
        parsed = json.loads(self.text())
        if not isinstance(parsed, dict):
            raise XboxClientError("Expected JSON object response.")
        return parsed


HttpTransport = Callable[[str, str, dict[str, str], bytes | None, float], HttpResponseData]


def _default_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
) -> HttpResponseData:
    validate_allowed_url(url)
    req = urlrequest.Request(url=url, data=body, headers=headers, method=method.upper())
    try:
        with urlrequest.urlopen(req, timeout=timeout) as resp:
            return HttpResponseData(
                status=int(resp.status),
                headers={k.lower(): v for k, v in resp.headers.items()},
                body=resp.read(),
            )
    except urlerror.HTTPError as exc:
        err_body = exc.read() if exc.fp is not None else b""
        return HttpResponseData(
            status=int(exc.code),
            headers={k.lower(): v for k, v in exc.headers.items()},
            body=err_body,
        )
    except urlerror.URLError as exc:
        raise XboxClientError(f"Network error contacting Xbox service: {exc.reason}") from exc


def validate_allowed_url(raw_url: str) -> urlparse.SplitResult:
    """Ensure outbound URLs strictly use HTTPS and target allowlisted Microsoft/Xbox hosts."""
    parsed = urlparse.urlsplit(raw_url)
    if parsed.scheme != "https":
        raise XboxClientError("Only HTTPS URLs are permitted.")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise XboxClientError(f"Host is not in allowlist: {host!r}")
    return parsed


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Return a copy of HTTP headers with Authorization and Signature values redacted for logging."""
    safe: dict[str, str] = {}
    for key, value in headers.items():
        low = key.lower()
        if low == "authorization":
            safe[key] = "[REDACTED]"
        elif low == "signature":
            safe[key] = f"[REDACTED {len(value)} chars]"
        else:
            safe[key] = value
    return safe


def resolve_client_id(explicit_client_id: str | None = None) -> str:
    """Resolve the public OAuth client ID from an argument or environment variables."""
    for candidate in (
        explicit_client_id,
        os.environ.get("SAVE_BRIDGE_X_CLIENT_ID"),
        os.environ.get("XBOX_OAUTH_CLIENT_ID"),
    ):
        if candidate and candidate.strip():
            return candidate.strip()
    raise XboxClientError(
        "No OAuth client ID configured. Set SAVE_BRIDGE_X_CLIENT_ID (or XBOX_OAUTH_CLIENT_ID) "
        "in your environment to run Microsoft Device Code authentication."
    )


def build_connected_storage_url(xuid: str, scid: str, subpath: str = "") -> tuple[str, str]:
    """Validate inputs and construct a confined Connected Storage URL and request path.

    Returns ``(full_url, path_and_query)``.
    """
    clean_xuid = xuid.strip()
    clean_scid = scid.strip().lower()
    if not _XUID_RE.match(clean_xuid):
        raise XboxClientError("XUID must be a numeric string (1-20 digits).")
    if not _UUID_RE.match(clean_scid):
        raise XboxClientError("SCID must be a valid GUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx).")

    clean_sub = subpath.strip().lstrip("/")
    if clean_sub:
        if ".." in clean_sub or "\\" in clean_sub or "\x00" in clean_sub or "@" in clean_sub:
            raise XboxClientError("Subpath contains forbidden traversal or control characters.")
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", clean_sub):
            raise XboxClientError("Subpath must be relative and cannot contain a URL scheme.")
        if not _SUBPATH_SAFE_RE.match(clean_sub):
            raise XboxClientError("Subpath contains unsupported characters.")

    prefix = f"/connectedstorage/users/xuid({clean_xuid})/scids/{clean_scid}"
    path_and_query = f"{prefix}/{clean_sub}" if clean_sub else prefix
    full_url = f"https://titlestorage.xboxlive.com{path_and_query}"
    parsed = validate_allowed_url(full_url)
    if parsed.hostname != "titlestorage.xboxlive.com" or not parsed.path.startswith(prefix):
        raise XboxClientError("Resolved URL escaped Connected Storage path boundary.")
    return full_url, path_and_query


def diagnose_status(status: int, method: str) -> str:
    """Return a clear, plain-language diagnosis for common Connected Storage HTTP status codes."""
    if 200 <= status < 300:
        return "Request succeeded."
    if status == 401:
        return "Unauthorized (401): XSTS token or PoP Signature was rejected or expired."
    if status == 403:
        return (
            "Forbidden (403): Access denied by Connected Storage. Consumer XSTS tokens often lack "
            "title-scoped, device, or sandbox claims required for restricted or console-only retail titles."
        )
    if status == 404:
        return "Not Found (404): No container, atom, or lock exists at that path for this XUID/SCID."
    if status == 409:
        return "Conflict (409): ETag or container version mismatch. Refresh state before retrying."
    if status == 412:
        return "Precondition Failed (412): Cloud object changed since your last ETag read."
    if status == 423:
        return "Locked (423): Another session (for example, an Xbox console or Quick Resume) holds the lock."
    if status == 429:
        return "Rate Limited (429): Too many requests. Back off before retrying."
    return f"HTTP {status} returned for {method.upper()}."


@dataclass(frozen=True)
class DeviceCodePrompt:
    """User-facing Microsoft Device Code prompt (contains no client secret)."""

    device_code: str = field(repr=False)
    user_code: str
    verification_uri: str
    expires_in: int
    interval: int
    message: str


@dataclass(frozen=True)
class TitleRecord:
    """Metadata returned from Title Hub for a played game."""

    name: str
    title_id: str
    title_id_hex: str | None
    scid: str | None
    pfn: str | None
    devices: list[str]


@dataclass
class XboxSession:
    """In-memory Xbox Live session with token redaction in ``__repr__``."""

    msa_access_token: str | None = field(default=None, repr=False)
    device_token: str | None = field(default=None, repr=False)
    user_token: str | None = field(default=None, repr=False)
    xsts_token: str | None = field(default=None, repr=False)
    uhs: str | None = field(default=None, repr=False)
    xuid: str | None = None
    gamertag: str | None = None
    relying_party: str | None = None
    expires_at: str | None = None

    @property
    def is_authenticated(self) -> bool:
        return bool(self.xsts_token and self.uhs and self.xuid)

    def authorization_header(self) -> str:
        if not self.xsts_token or not self.uhs:
            raise XboxClientError("Session does not have an active XSTS token.")
        return f"XBL3.0 x={self.uhs};{self.xsts_token}"

    def safe_summary(self) -> dict[str, object]:
        return {
            "has_msa_token": bool(self.msa_access_token),
            "has_device_token": bool(self.device_token),
            "has_user_token": bool(self.user_token),
            "has_xsts_token": bool(self.xsts_token),
            "xuid": self.xuid,
            "gamertag": self.gamertag,
            "relying_party": self.relying_party,
            "expires_at": self.expires_at,
        }


@dataclass(frozen=True)
class StorageResponse:
    """Structured result returned from a Connected Storage request."""

    ok: bool
    status: int
    url: str
    method: str
    etag: str | None
    request_headers_redacted: dict[str, str]
    response_headers: dict[str, str]
    body: bytes
    body_sha256: str
    diagnosis: str


class XboxPoPSigner:
    """ECDSA P-256 Proof-of-Possession signer for Xbox Live ``Signature`` headers.

    Requires the optional ``cryptography`` package (``pip install 'save-bridge-x[xbox]'``).
    """

    def __init__(self) -> None:
        try:
            from cryptography.hazmat.primitives.asymmetric import ec
        except ImportError as exc:
            raise XboxClientError(
                "ECDSA PoP signing requires the optional 'cryptography' package. "
                "Install it with: pip install 'save-bridge-x[xbox]'"
            ) from exc

        self.device_id = "{" + str(uuid.uuid4()).upper() + "}"
        self._private_key = ec.generate_private_key(ec.SECP256R1())
        numbers = self._private_key.public_key().public_numbers()
        self.jwk = {
            "kty": "EC",
            "crv": "P-256",
            "x": base64.urlsafe_b64encode(numbers.x.to_bytes(32, "big")).rstrip(b"=").decode("ascii"),
            "y": base64.urlsafe_b64encode(numbers.y.to_bytes(32, "big")).rstrip(b"=").decode("ascii"),
            "alg": "ES256",
            "use": "sig",
        }

    def sign(self, method: str, path_and_query: str, auth_header: str, body: bytes) -> str:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

        filetime = int((time.time() + _FILETIME_OFFSET_SECONDS) * _TICKS_PER_SECOND)
        ts_bytes = filetime.to_bytes(8, "big")
        payload = (
            _POLICY_BYTES + b"\x00"
            + ts_bytes + b"\x00"
            + method.upper().encode("utf-8") + b"\x00"
            + path_and_query.encode("utf-8") + b"\x00"
            + auth_header.encode("utf-8") + b"\x00"
            + body + b"\x00"
        )
        der_sig = self._private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        raw_rs = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return base64.b64encode(_POLICY_BYTES + ts_bytes + raw_rs).decode("ascii")


class XboxAuthClient:
    """Implements Microsoft Device Code -> Device/User Token -> XSTS -> Title Hub flow."""

    def __init__(
        self,
        *,
        client_id: str | None = None,
        transport: HttpTransport | None = None,
        signer: XboxPoPSigner | None = None,
        timeout: float = 20.0,
    ) -> None:
        self._explicit_client_id = client_id
        self._transport = transport or _default_transport
        self.signer = signer
        self.timeout = timeout

    def _sign_if_available(self, method: str, path: str, auth_header: str, body: bytes) -> dict[str, str]:
        if self.signer is None:
            return {}
        return {"Signature": self.signer.sign(method, path, auth_header, body)}

    def start_device_code(self, scope: str = "XboxLive.signin offline_access") -> DeviceCodePrompt:
        """Start OAuth 2.0 Device Code authorization without collecting user passwords."""
        cid = resolve_client_id(self._explicit_client_id)
        url = "https://login.microsoftonline.com/consumers/oauth2/v2.0/devicecode"
        body = urlparse.urlencode({"client_id": cid, "scope": scope}).encode("utf-8")
        resp = self._transport(
            "POST",
            url,
            {"Content-Type": "application/x-www-form-urlencoded"},
            body,
            self.timeout,
        )
        data = resp.json()
        if not resp.ok:
            raise XboxClientError(str(data.get("error_description") or data.get("error") or f"HTTP {resp.status}"))
        raw_uri = str(data.get("verification_uri", "https://microsoft.com/link"))
        safe_uri = raw_uri if raw_uri.startswith("https://") else "https://microsoft.com/link"
        return DeviceCodePrompt(
            device_code=str(data["device_code"]),
            user_code=str(data["user_code"]),
            verification_uri=safe_uri,
            expires_in=int(data.get("expires_in", 900)),
            interval=int(data.get("interval", 5)),
            message=str(data.get("message", f"Open {safe_uri} and enter code {data['user_code']}")),
        )

    def poll_device_code_once(self, prompt: DeviceCodePrompt, session: XboxSession) -> str:
        """Poll Microsoft once for device-code completion. Returns pending|slow_down|authorized."""
        cid = resolve_client_id(self._explicit_client_id)
        url = "https://login.microsoftonline.com/consumers/oauth2/v2.0/token"
        body = urlparse.urlencode(
            {
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "client_id": cid,
                "device_code": prompt.device_code,
            }
        ).encode("utf-8")
        resp = self._transport(
            "POST",
            url,
            {"Content-Type": "application/x-www-form-urlencoded"},
            body,
            self.timeout,
        )
        data = resp.json()
        if resp.ok and isinstance(data.get("access_token"), str):
            session.msa_access_token = data["access_token"]
            return "authorized"
        err = str(data.get("error", ""))
        if err in ("authorization_pending", "slow_down"):
            return err
        raise XboxClientError(str(data.get("error_description") or err or f"Token poll failed ({resp.status})"))

    def exchange_for_xsts(
        self,
        session: XboxSession,
        *,
        relying_party: str = "http://xboxlive.com",
        sandbox_id: str = "RETAIL",
        rps_prefix: str = "d=",
    ) -> XboxSession:
        """Exchange the session's MSA token for an Xbox User Token and XSTS Token."""
        if not session.msa_access_token:
            raise XboxClientError("Complete Device Code sign-in before exchanging for XSTS.")
        if relying_party not in ALLOWED_RELYING_PARTIES:
            raise XboxClientError(f"Unsupported relying party: {relying_party}")
        if rps_prefix not in ("d=", "t="):
            raise XboxClientError("rps_prefix must be 'd=' or 't='.")

        # Optional PoP device token when signer is configured
        if self.signer is not None:
            dev_path = "/device/authenticate"
            dev_body = json.dumps(
                {
                    "Properties": {
                        "AuthMethod": "ProofOfPossession",
                        "Id": self.signer.device_id,
                        "DeviceType": "Win32",
                        "Version": "10.0.22631",
                        "ProofKey": self.signer.jwk,
                    },
                    "RelyingParty": "http://auth.xboxlive.com",
                    "TokenType": "JWT",
                }
            ).encode("utf-8")
            dev_headers = {
                "Content-Type": "application/json",
                "x-xbl-contract-version": "1",
                **self._sign_if_available("POST", dev_path, "", dev_body),
            }
            dev_resp = self._transport(
                "POST", f"https://device.auth.xboxlive.com{dev_path}", dev_headers, dev_body, self.timeout
            )
            if dev_resp.ok:
                tok = dev_resp.json().get("Token")
                session.device_token = tok if isinstance(tok, str) else None

        # User Token (XASU)
        user_path = "/user/authenticate"
        user_body = json.dumps(
            {
                "Properties": {
                    "AuthMethod": "RPS",
                    "SiteName": "user.auth.xboxlive.com",
                    "RpsTicket": f"{rps_prefix}{session.msa_access_token}",
                },
                "RelyingParty": "http://auth.xboxlive.com",
                "TokenType": "JWT",
            }
        ).encode("utf-8")
        user_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "x-xbl-contract-version": "1",
            **self._sign_if_available("POST", user_path, "", user_body),
        }
        user_resp = self._transport(
            "POST", f"https://user.auth.xboxlive.com{user_path}", user_headers, user_body, self.timeout
        )
        if not user_resp.ok:
            raise XboxClientError(f"User token exchange failed (HTTP {user_resp.status}).")
        user_tok = user_resp.json().get("Token")
        if not isinstance(user_tok, str):
            raise XboxClientError("User token response missing Token field.")
        session.user_token = user_tok

        # XSTS Token
        props: dict[str, object] = {"SandboxId": sandbox_id, "UserTokens": [user_tok]}
        if session.device_token:
            props["DeviceToken"] = session.device_token
        xsts_path = "/xsts/authorize"
        xsts_body = json.dumps(
            {"Properties": props, "RelyingParty": relying_party, "TokenType": "JWT"}
        ).encode("utf-8")
        xsts_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "x-xbl-contract-version": "1",
            **self._sign_if_available("POST", xsts_path, "", xsts_body),
        }
        xsts_resp = self._transport(
            "POST", f"https://xsts.auth.xboxlive.com{xsts_path}", xsts_headers, xsts_body, self.timeout
        )
        if not xsts_resp.ok:
            raise XboxClientError(f"XSTS authorization failed (HTTP {xsts_resp.status}).")

        xsts_data = xsts_resp.json()
        token = xsts_data.get("Token")
        claims = xsts_data.get("DisplayClaims")
        xui_list = claims.get("xui") if isinstance(claims, dict) else None
        xui = xui_list[0] if isinstance(xui_list, list) and xui_list and isinstance(xui_list[0], dict) else {}
        uhs = xui.get("uhs")
        if not isinstance(token, str) or not isinstance(uhs, str):
            raise XboxClientError("XSTS response missing Token or uhs claim.")

        session.xsts_token = token
        session.uhs = uhs
        session.xuid = str(xui["xid"]) if "xid" in xui else session.xuid
        session.gamertag = str(xui["gtg"]) if "gtg" in xui else session.gamertag
        session.relying_party = relying_party
        session.expires_at = str(xsts_data["NotAfter"]) if "NotAfter" in xsts_data else None
        return session

    def fetch_title_history(self, session: XboxSession) -> list[TitleRecord]:
        """Query Title Hub to discover SCID, Title ID, and PFN values for played games."""
        if not session.is_authenticated or not session.xuid:
            raise XboxClientError("Authenticate and acquire an XSTS token before calling Title Hub.")
        if not _XUID_RE.match(session.xuid):
            raise XboxClientError("Invalid session XUID.")

        path = f"/users/xuid({session.xuid})/titles/titlehistory/decoration/scid,detail"
        auth = session.authorization_header()
        headers = {
            "Authorization": auth,
            "x-xbl-contract-version": "2",
            "Accept": "application/json",
            **self._sign_if_available("GET", path, auth, b""),
        }
        resp = self._transport("GET", f"https://titlehub.xboxlive.com{path}", headers, None, self.timeout)
        if not resp.ok:
            raise XboxClientError(f"Title Hub request failed (HTTP {resp.status}).")

        raw_titles = resp.json().get("titles")
        if not isinstance(raw_titles, list):
            return []

        records: list[TitleRecord] = []
        for item in raw_titles:
            if not isinstance(item, dict):
                continue
            tid = str(item.get("titleId", ""))
            tid_hex = f"{int(tid):08X}" if tid.isdigit() else None
            devs = item.get("devices")
            records.append(
                TitleRecord(
                    name=str(item.get("name", "Untitled")),
                    title_id=tid,
                    title_id_hex=tid_hex,
                    scid=str(item["serviceConfigId"]) if isinstance(item.get("serviceConfigId"), str) else None,
                    pfn=str(item["pfn"]) if isinstance(item.get("pfn"), str) else None,
                    devices=[str(d) for d in devs] if isinstance(devs, list) else [],
                )
            )
        return records

    def fetch_my_profile(self, session: XboxSession) -> tuple[str | None, str | None]:
        """Resolve the authenticated user's XUID and Gamertag from profile.xboxlive.com."""
        path = "/users/me/profile/settings?settings=Gamertag"
        auth = session.authorization_header()
        headers = {
            "Authorization": auth,
            "x-xbl-contract-version": "2",
            "Accept": "application/json",
            **self._sign_if_available("GET", path, auth, b""),
        }
        resp = self._transport("GET", f"https://profile.xboxlive.com{path}", headers, None, self.timeout)
        if not resp.ok:
            raise XboxClientError(f"Profile lookup failed (HTTP {resp.status}).")
        users = resp.json().get("profileUsers")
        if not isinstance(users, list) or not users or not isinstance(users[0], dict):
            return None, None
        first = users[0]
        raw_xid = str(first.get("id", ""))
        xuid = raw_xid if _XUID_RE.match(raw_xid) else None
        gamertag: str | None = None
        settings = first.get("settings")
        if isinstance(settings, list):
            for entry in settings:
                if isinstance(entry, dict) and entry.get("id") == "Gamertag" and isinstance(entry.get("value"), str):
                    gamertag = entry["value"]
                    break
        return xuid, gamertag


class ConnectedStorageClient:
    """Client for ``titlestorage.xboxlive.com/connectedstorage/...`` requests.

    Mutating calls require ``confirm_write=True``. Use ``with client.lock(scid):`` so any
    acquired cloud lock is released automatically in ``finally``.
    """

    def __init__(
        self,
        session: XboxSession,
        *,
        contract_version: str = "107",
        pfn: str | None = None,
        transport: HttpTransport | None = None,
        signer: XboxPoPSigner | None = None,
        timeout: float = 30.0,
    ) -> None:
        if not _CONTRACT_RE.match(contract_version):
            raise XboxClientError("contract_version must be a numeric string (e.g., '107').")
        self.session = session
        self.contract_version = contract_version
        self.pfn = pfn.strip() if pfn else None
        self._transport = transport or _default_transport
        self.signer = signer
        self.timeout = timeout

    def request_storage(
        self,
        method: str,
        scid: str,
        subpath: str = "",
        *,
        xuid: str | None = None,
        body: bytes = b"",
        content_type: str = "application/octet-stream",
        if_match: str | None = None,
        confirm_write: bool = False,
    ) -> StorageResponse:
        """Execute a validated Connected Storage request.

        Raises ``WriteConfirmationError`` if ``method`` is mutating and ``confirm_write`` is False.
        """
        verb = method.upper()
        if verb not in ("GET", "PUT", "DELETE"):
            raise XboxClientError(f"Unsupported Connected Storage method: {verb}")
        if verb in MUTATING_METHODS and not confirm_write:
            raise WriteConfirmationError(
                f"Refusing {verb} request to Connected Storage without explicit confirm_write=True."
            )

        target_xuid = (xuid or self.session.xuid or "").strip()
        full_url, path_and_query = build_connected_storage_url(target_xuid, scid, subpath)
        auth = self.session.authorization_header()

        headers: dict[str, str] = {
            "Authorization": auth,
            "x-xbl-contract-version": self.contract_version,
            "Accept": "application/json, application/octet-stream, */*",
        }
        if self.signer is not None:
            headers["Signature"] = self.signer.sign(verb, path_and_query, auth, body)
        if self.pfn:
            headers["x-xbl-pfn"] = self.pfn
        if if_match:
            headers["If-Match"] = if_match
        if verb == "PUT":
            headers["Content-Type"] = content_type

        resp = self._transport(verb, full_url, headers, body if verb == "PUT" else None, self.timeout)
        return StorageResponse(
            ok=resp.ok,
            status=resp.status,
            url=full_url,
            method=verb,
            etag=resp.headers.get("etag"),
            request_headers_redacted=redact_headers(headers),
            response_headers=resp.headers,
            body=resp.body,
            body_sha256=hashlib.sha256(resp.body).hexdigest(),
            diagnosis=diagnose_status(resp.status, verb),
        )

    @contextmanager
    def lock(self, scid: str, *, xuid: str | None = None, confirm_write: bool = False) -> Iterator[str | None]:
        """Acquire ``PUT .../lock`` and always release it with ``DELETE .../lock`` in ``finally``."""
        acquire = self.request_storage("PUT", scid, "lock", xuid=xuid, confirm_write=confirm_write)
        if not acquire.ok:
            raise XboxClientError(f"Failed to acquire lock: {acquire.diagnosis}")
        etag = acquire.etag
        try:
            yield etag
        finally:
            self.request_storage(
                "DELETE",
                scid,
                "lock",
                xuid=xuid,
                if_match=etag,
                confirm_write=True,
            )


MAX_AUTO_PULL_CONTAINERS = 25
MAX_AUTO_PULL_ATOMS_PER_CONTAINER = 50
MAX_AUTO_PULL_TOTAL_BYTES = 64 * 1024 * 1024
_SAFE_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9._\-~(),]+$")


def _sanitize_discovered_path(raw: str) -> str | None:
    cleaned = raw.strip().lstrip("/")
    if not cleaned or len(cleaned) > 260:
        return None
    if ".." in cleaned or "\\" in cleaned or "\x00" in cleaned or "@" in cleaned:
        return None
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", cleaned):
        return None
    parts = [p for p in cleaned.split("/") if p]
    if not parts or not all(_SAFE_SEGMENT_RE.match(p) for p in parts):
        return None
    return "/".join(parts)


def extract_discovered_entries(payload: bytes, content_type: str, mode: str) -> list[str]:
    """Defensively extract container or atom paths from JSON/XML Connected Storage listings."""
    if not payload:
        return []
    text = payload.decode("utf-8", errors="replace").strip()
    if not text:
        return []
    ct = content_type.lower()

    if "json" in ct or text.startswith(("{", "[")):
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            return []
        found: list[str] = []
        seen: set[str] = set()
        container_keys = ("blobs", "containers", "items", "values", "data")
        name_fields = (
            ("fileName", "containerName", "name", "displayName", "path")
            if mode == "containers"
            else ("atomId", "atomName", "fileName", "name", "id", "blobName", "path", "guid")
        )

        def push(val: object) -> None:
            if isinstance(val, str):
                safe = _sanitize_discovered_path(val)
                if safe and safe.lower() != "lock" and safe not in seen:
                    seen.add(safe)
                    found.append(safe)

        def walk(node: object, depth: int) -> None:
            if depth > 5 or node is None:
                return
            if isinstance(node, list):
                for el in node:
                    if isinstance(el, str):
                        push(el)
                    else:
                        walk(el, depth + 1)
                return
            if not isinstance(node, dict):
                return
            if mode == "atoms" and isinstance(node.get("atoms"), dict):
                for k, v in node["atoms"].items():
                    if isinstance(v, str):
                        push(v)
                    elif isinstance(v, dict):
                        push(v.get("atomId") or v.get("id") or v.get("name") or k)
                    else:
                        push(k)
            elif mode == "atoms" and isinstance(node.get("atoms"), list):
                walk(node["atoms"], depth + 1)
            for f in name_fields:
                if f in node:
                    push(node[f])
            for k in container_keys:
                if k in node:
                    walk(node[k], depth + 1)

        walk(obj, 0)
        return found

    if "xml" in ct or text.startswith("<"):
        tags = (
            ("fileName", "containerName", "name", "displayName")
            if mode == "containers"
            else ("atomId", "atomName", "fileName", "name", "id", "guid")
        )
        found_xml: list[str] = []
        seen_xml: set[str] = set()
        for tag in tags:
            for match in re.finditer(rf"<{tag}>([^<]{{1,260}})</{tag}>", text, re.IGNORECASE):
                safe = _sanitize_discovered_path(match.group(1))
                if safe and safe.lower() != "lock" and safe not in seen_xml:
                    seen_xml.add(safe)
                    found_xml.append(safe)
        return found_xml

    return []


def auto_pull_saves(
    client: ConnectedStorageClient,
    scid: str,
    *,
    xuid: str | None = None,
    pfn: str = "",
    save_callback: Callable[[str, str, str, str, bytes, int | None], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Automated strictly read-only Connected Storage pull (GET only, no /lock).

    1. GET .../scids/{scid}              -> list containers
    2. GET .../scids/{scid}/{container}  -> fetch atom map
    3. GET .../scids/{scid}/{atom_id}    -> download save atoms
    """
    target_xuid = (xuid or client.session.xuid or "").strip()
    clean_scid = scid.strip().lower()
    # Validate root scope upfront
    build_connected_storage_url(target_xuid, clean_scid, "")

    started_at = datetime.now(timezone.utc).isoformat()
    items: list[dict[str, Any]] = []
    backups: list[dict[str, Any]] = []
    total_bytes = 0

    root_resp = client.request_storage("GET", clean_scid, "", xuid=target_xuid)
    root_backup: dict[str, Any] | None = None
    if root_resp.ok and root_resp.body:
        total_bytes += len(root_resp.body)
        if save_callback is not None:
            root_backup = save_callback(target_xuid, clean_scid, "AUTO_LIST", "", root_resp.body, root_resp.status)
            backups.append(root_backup)

    items.append(
        {
            "stage": "list_containers",
            "subpath": "(root)",
            "status": root_resp.status,
            "ok": root_resp.ok,
            "sizeBytes": len(root_resp.body),
            "sha256": root_resp.body_sha256 if root_resp.body else None,
            "backupId": root_backup["id"] if root_backup else None,
            "diagnosis": root_resp.diagnosis,
        }
    )

    if not root_resp.ok:
        overall = "forbidden" if root_resp.status == 403 else "not_found" if root_resp.status == 404 else "error"
        return {
            "xuid": target_xuid,
            "scid": clean_scid,
            "pfn": pfn,
            "contractVersion": client.contract_version,
            "startedAt": started_at,
            "finishedAt": datetime.now(timezone.utc).isoformat(),
            "containersDiscovered": 0,
            "atomsDiscovered": 0,
            "filesDownloaded": 0,
            "totalBytes": total_bytes,
            "overallStatus": overall,
            "summaryMessage": root_resp.diagnosis,
            "items": items,
            "backups": backups,
        }

    containers = extract_discovered_entries(
        root_resp.body, root_resp.response_headers.get("content-type", ""), "containers"
    )[:MAX_AUTO_PULL_CONTAINERS]

    if not containers:
        return {
            "xuid": target_xuid,
            "scid": clean_scid,
            "pfn": pfn,
            "contractVersion": client.contract_version,
            "startedAt": started_at,
            "finishedAt": datetime.now(timezone.utc).isoformat(),
            "containersDiscovered": 0,
            "atomsDiscovered": 0,
            "filesDownloaded": len(backups),
            "totalBytes": total_bytes,
            "overallStatus": "empty",
            "summaryMessage": (
                "Root listing responded HTTP 200, but no container names matched the JSON/XML schema. "
                "Download the raw root snapshot in Backup & WGS to inspect its format."
            ),
            "items": items,
            "backups": backups,
        }

    atoms_discovered = 0
    downloaded_atoms = 0

    for container in containers:
        if total_bytes >= MAX_AUTO_PULL_TOTAL_BYTES:
            break
        map_resp = client.request_storage("GET", clean_scid, container, xuid=target_xuid)
        map_backup: dict[str, Any] | None = None
        if map_resp.ok and map_resp.body:
            total_bytes += len(map_resp.body)
            if save_callback is not None:
                map_backup = save_callback(
                    target_xuid, clean_scid, "AUTO_MAP", container, map_resp.body, map_resp.status
                )
                backups.append(map_backup)

        items.append(
            {
                "stage": "atom_map",
                "subpath": container,
                "containerName": container,
                "status": map_resp.status,
                "ok": map_resp.ok,
                "sizeBytes": len(map_resp.body),
                "sha256": map_resp.body_sha256 if map_resp.body else None,
                "backupId": map_backup["id"] if map_backup else None,
                "diagnosis": map_resp.diagnosis,
            }
        )

        if not map_resp.ok:
            continue

        atoms = extract_discovered_entries(
            map_resp.body, map_resp.response_headers.get("content-type", ""), "atoms"
        )[:MAX_AUTO_PULL_ATOMS_PER_CONTAINER]
        atoms_discovered += len(atoms)

        for atom_id in atoms:
            if total_bytes >= MAX_AUTO_PULL_TOTAL_BYTES:
                break
            if atom_id == container:
                continue
            atom_resp = client.request_storage("GET", clean_scid, atom_id, xuid=target_xuid)
            atom_backup: dict[str, Any] | None = None
            if atom_resp.ok and atom_resp.body:
                total_bytes += len(atom_resp.body)
                downloaded_atoms += 1
                if save_callback is not None:
                    atom_backup = save_callback(
                        target_xuid, clean_scid, "AUTO_ATOM", atom_id, atom_resp.body, atom_resp.status
                    )
                    backups.append(atom_backup)

            items.append(
                {
                    "stage": "download_atom",
                    "subpath": atom_id,
                    "containerName": container,
                    "status": atom_resp.status,
                    "ok": atom_resp.ok,
                    "sizeBytes": len(atom_resp.body),
                    "sha256": atom_resp.body_sha256 if atom_resp.body else None,
                    "backupId": atom_backup["id"] if atom_backup else None,
                    "diagnosis": atom_resp.diagnosis,
                }
            )

    any_failed = any(not i["ok"] for i in items)
    overall_status = "error" if not backups and any_failed else "partial" if any_failed else "success"
    summary_msg = (
        f"Pulled {len(containers)} container(s) and downloaded {downloaded_atoms} save atom(s) ({total_bytes:,} bytes)."
        if downloaded_atoms > 0
        else f"Listed {len(containers)} container(s) and saved {len(backups)} metadata snapshot(s)."
    )
    return {
        "xuid": target_xuid,
        "scid": clean_scid,
        "pfn": pfn,
        "contractVersion": client.contract_version,
        "startedAt": started_at,
        "finishedAt": datetime.now(timezone.utc).isoformat(),
        "containersDiscovered": len(containers),
        "atomsDiscovered": atoms_discovered,
        "filesDownloaded": len(backups),
        "totalBytes": total_bytes,
        "overallStatus": overall_status,
        "summaryMessage": summary_msg,
        "items": items,
        "backups": backups,
    }


def _sanitize_zip_entry_name(raw_name: str) -> str:
    cleaned = raw_name.replace("\\", "/").lstrip("/")
    parts = [p for p in cleaned.split("/") if p and p not in (".", "..")]
    safe = "/".join(parts)
    return re.sub(r"[\x00-\x1f]", "_", safe) or "file.bin"


def build_store_zip(entries: list[tuple[str, bytes]]) -> bytes:
    """Build an uncompressed PKZIP archive using stdlib zipfile with sanitized entry paths."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_STORED) as zf:
        for name, data in entries:
            zf.writestr(_sanitize_zip_entry_name(name), data)
    return buf.getvalue()


def auto_push_save(
    client: ConnectedStorageClient,
    scid: str,
    subpath: str,
    payload: bytes,
    *,
    xuid: str | None = None,
    if_match: str | None = None,
    content_type: str = "application/octet-stream",
    confirm_write: bool = False,
    held_lock_etag: str | None = None,
    already_locked: bool = False,
    save_callback: Callable[[str, str, str, str, bytes, int | None], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Automated Connected Storage push pipeline with pre-backup and guaranteed lock cleanup."""
    if not confirm_write:
        raise WriteConfirmationError(
            "Explicit write confirmation (confirm_write=True) is required before pushing to Xbox Cloud."
        )
    target_xuid = (xuid or client.session.xuid or "").strip()
    clean_scid = scid.strip().lower()
    clean_sub = subpath.strip().lstrip("/")
    if not clean_sub or clean_sub.lower() == "lock":
        raise XboxClientError("Specify a valid target subpath (cannot push directly to /lock).")
    build_connected_storage_url(target_xuid, clean_scid, clean_sub)

    payload_sha = hashlib.sha256(payload).hexdigest()
    steps: list[dict[str, Any]] = []
    pre_backup_id: str | None = None
    pre_backup_sha: str | None = None
    active_if_match = if_match.strip() if if_match and if_match.strip() else None
    lock_acquired_here = False
    lock_released = False
    lock_etag = held_lock_etag
    upload_status: int | None = None
    upload_ok = False
    result_etag: str | None = None

    # 1. Pre-push snapshot
    try:
        pre = client.request_storage("GET", clean_scid, clean_sub, xuid=target_xuid)
        if pre.ok and pre.body:
            pre_backup_sha = pre.body_sha256
            if save_callback is not None:
                entry = save_callback(target_xuid, clean_scid, "PRE_AUTO_PUSH", clean_sub, pre.body, pre.status)
                pre_backup_id = str(entry.get("id"))
            if not active_if_match and pre.etag:
                active_if_match = pre.etag
            steps.append(
                {
                    "step": "pre_backup",
                    "status": pre.status,
                    "ok": True,
                    "detail": f"Backed up existing cloud file ({len(pre.body)} bytes, SHA-256 {pre.body_sha256[:12]}...).",
                }
            )
        else:
            steps.append(
                {
                    "step": "pre_backup",
                    "status": pre.status,
                    "ok": pre.status == 404,
                    "detail": "Target does not exist yet (new upload)." if pre.status == 404 else pre.diagnosis,
                }
            )
    except XboxClientError as exc:
        steps.append({"step": "pre_backup", "status": None, "ok": False, "detail": str(exc)})

    # 2. Acquire lock -> 3. PUT -> 4. Always release lock in finally
    try:
        if already_locked:
            steps.append(
                {
                    "step": "acquire_lock",
                    "status": 200,
                    "ok": True,
                    "detail": "Reusing lock already held by this session.",
                }
            )
        else:
            lock_resp = client.request_storage("PUT", clean_scid, "lock", xuid=target_xuid, confirm_write=True)
            if not lock_resp.ok:
                steps.append(
                    {
                        "step": "acquire_lock",
                        "status": lock_resp.status,
                        "ok": False,
                        "detail": f"Could not acquire /lock: {lock_resp.diagnosis}",
                    }
                )
                return {
                    "xuid": target_xuid,
                    "scid": clean_scid,
                    "subpath": clean_sub,
                    "payloadBytes": len(payload),
                    "payloadSha256": payload_sha,
                    "preBackupId": pre_backup_id,
                    "preBackupSha256": pre_backup_sha,
                    "lockAcquired": False,
                    "lockReleased": False,
                    "etag": None,
                    "uploadStatus": None,
                    "ok": False,
                    "summaryMessage": f"Aborted before upload because lock acquisition failed: {lock_resp.diagnosis}",
                    "steps": steps,
                }
            lock_acquired_here = True
            lock_etag = lock_resp.etag
            steps.append(
                {
                    "step": "acquire_lock",
                    "status": lock_resp.status,
                    "ok": True,
                    "detail": f"Lock acquired{f' (ETag {lock_resp.etag})' if lock_resp.etag else ''}.",
                }
            )

        put_resp = client.request_storage(
            "PUT",
            clean_scid,
            clean_sub,
            xuid=target_xuid,
            body=payload,
            content_type=content_type or "application/octet-stream",
            if_match=active_if_match,
            confirm_write=True,
        )
        upload_status = put_resp.status
        upload_ok = put_resp.ok
        result_etag = put_resp.etag
        steps.append(
            {
                "step": "upload_put",
                "status": put_resp.status,
                "ok": put_resp.ok,
                "detail": (
                    f"Uploaded {len(payload)} bytes to {clean_sub}."
                    if put_resp.ok
                    else put_resp.diagnosis
                ),
            }
        )
    finally:
        if lock_acquired_here:
            try:
                rel = client.request_storage(
                    "DELETE",
                    clean_scid,
                    "lock",
                    xuid=target_xuid,
                    if_match=lock_etag,
                    confirm_write=True,
                )
                lock_released = rel.ok or rel.status == 404
                steps.append(
                    {
                        "step": "release_lock",
                        "status": rel.status,
                        "ok": lock_released,
                        "detail": (
                            "Sync lock released cleanly."
                            if lock_released
                            else f"Warning: lock release returned HTTP {rel.status}."
                        ),
                    }
                )
            except XboxClientError as exc:
                steps.append({"step": "release_lock", "status": None, "ok": False, "detail": str(exc)})

    return {
        "xuid": target_xuid,
        "scid": clean_scid,
        "subpath": clean_sub,
        "payloadBytes": len(payload),
        "payloadSha256": payload_sha,
        "preBackupId": pre_backup_id,
        "preBackupSha256": pre_backup_sha,
        "lockAcquired": lock_acquired_here,
        "lockReleased": lock_released,
        "etag": result_etag,
        "uploadStatus": upload_status,
        "ok": upload_ok,
        "summaryMessage": (
            f"Pushed {len(payload):,} bytes to {clean_sub} (SHA-256 {payload_sha[:12]}...)."
            if upload_ok
            else f"Upload failed ({upload_status or 'error'})."
        ),
        "steps": steps,
    }


