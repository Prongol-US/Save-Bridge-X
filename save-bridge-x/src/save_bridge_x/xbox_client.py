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
import base64
import hashlib
import json
import os
import re
import time
from typing import Iterator
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest
import uuid

ALLOWED_HOSTS = frozenset(
    {
        "login.microsoftonline.com",
        "device.auth.xboxlive.com",
        "user.auth.xboxlive.com",
        "xsts.auth.xboxlive.com",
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
