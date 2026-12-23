export interface TemplateContext {
  xuid: string;
  scid: string;
  pfn: string;
  contractVersion: string;
  relyingParty: string;
}

export interface DesktopSourceFile {
  id: string;
  filename: string;
  language: string;
  description: string;
  code: string;
}

export function buildDesktopSourcePack(ctx: TemplateContext): DesktopSourceFile[] {
  const xuid = ctx.xuid || '2533274790395904';
  const scid = ctx.scid || '00000000-0000-0000-0000-000000000000';
  const pfn = ctx.pfn || 'Publisher.GameTitle_8wekyb3d8bbwe';
  const contract = ctx.contractVersion || '107';
  const relyingParty = ctx.relyingParty || 'http://xboxlive.com';

  const pythonClient = `"""
Direct Xbox Connected Storage REST Client (Python 3.11+)
Dependencies: pip install cryptography requests

Features:
- Real OAuth 2.0 Device Code flow (never asks for raw password)
- ECDSA P-256 Proof-of-Possession Device Token + Xbox Signature header
- XASU -> XSTS exchange
- Title Hub SCID/TitleID/PFN lookup
- Connected Storage lock manager (always releases lock in finally)
- Timestamped SHA-256 backup before any PUT/DELETE
"""

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import base64
import hashlib
import json
import os
import time
import uuid
import requests
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

FILETIME_OFFSET = 11644473600
TICKS_PER_SECOND = 10_000_000
POLICY_BYTES = b"\\x00\\x00\\x00\\x01"

DEFAULT_XUID = "${xuid}"
DEFAULT_SCID = "${scid}"
DEFAULT_PFN = "${pfn}"
CONTRACT_VERSION = "${contract}"
RELYING_PARTY = "${relyingParty}"


class XboxPoPSigner:
    def __init__(self) -> None:
        self.device_id = "{" + str(uuid.uuid4()).upper() + "}"
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        pub = self.private_key.public_key().public_numbers()
        self.jwk = {
            "kty": "EC",
            "crv": "P-256",
            "x": base64.urlsafe_b64encode(pub.x.to_bytes(32, "big")).rstrip(b"=").decode(),
            "y": base64.urlsafe_b64encode(pub.y.to_bytes(32, "big")).rstrip(b"=").decode(),
            "alg": "ES256",
            "use": "sig",
        }

    def sign(self, method: str, path_and_query: str, auth_header: str, body: bytes) -> str:
        filetime = int((time.time() + FILETIME_OFFSET) * TICKS_PER_SECOND)
        ts_bytes = filetime.to_bytes(8, "big")
        payload = (
            POLICY_BYTES + b"\\x00"
            + ts_bytes + b"\\x00"
            + method.upper().encode("utf-8") + b"\\x00"
            + path_and_query.encode("utf-8") + b"\\x00"
            + auth_header.encode("utf-8") + b"\\x00"
            + body + b"\\x00"
        )
        der_sig = self.private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        raw_rs = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return base64.b64encode(POLICY_BYTES + ts_bytes + raw_rs).decode("ascii")


class ConnectedStorageClient:
    def __init__(self, xuid: str, uhs: str, xsts_token: str, signer: XboxPoPSigner) -> None:
        self.xuid = xuid
        self.auth_header = f"XBL3.0 x={uhs};{xsts_token}"
        self.signer = signer
        self.http = requests.Session()

    def _request(
        self,
        method: str,
        scid: str,
        subpath: str,
        contract_version: str = CONTRACT_VERSION,
        pfn: str | None = DEFAULT_PFN,
        if_match: str | None = None,
        body: bytes = b"",
        content_type: str = "application/octet-stream",
    ) -> requests.Response:
        clean = subpath.lstrip("/")
        path = f"/connectedstorage/users/xuid({self.xuid})/scids/{scid.lower()}"
        if clean:
            path = f"{path}/{clean}"
        url = f"https://titlestorage.xboxlive.com{path}"
        headers = {
            "Authorization": self.auth_header,
            "x-xbl-contract-version": contract_version,
            "Signature": self.signer.sign(method, path, self.auth_header, body),
        }
        if pfn:
            headers["x-xbl-pfn"] = pfn
        if if_match:
            headers["If-Match"] = if_match
        if method.upper() == "PUT":
            headers["Content-Type"] = content_type
        return self.http.request(method.upper(), url, headers=headers, data=body if method.upper() == "PUT" else None, timeout=30)

    def backup_snapshot(self, scid: str, subpath: str, data: bytes, backup_dir: Path = Path("./backups")) -> Path:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_dir.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256(data).hexdigest()
        target = backup_dir / f"{scid}_{stamp}_{digest[:10]}.bin"
        tmp = target.with_suffix(".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, target)
        target.with_suffix(".sha256").write_text(f"{digest}  {target.name}\\n", encoding="utf-8")
        return target

    @contextmanager
    def acquire_lock(self, scid: str, contract_version: str = CONTRACT_VERSION, pfn: str | None = DEFAULT_PFN):
        lock_resp = self._request("PUT", scid, "lock", contract_version=contract_version, pfn=pfn)
        if not lock_resp.ok:
            raise RuntimeError(f"Lock failed ({lock_resp.status_code}): {lock_resp.text[:300]}")
        etag = lock_resp.headers.get("ETag")
        try:
            yield etag
        finally:
            rel = self._request("DELETE", scid, "lock", contract_version=contract_version, pfn=pfn, if_match=etag)
            if not rel.ok and rel.status_code != 404:
                print(f"[WARN] Release lock returned {rel.status_code}: {rel.text[:200]}")

    def read_path(self, scid: str, subpath: str, save_backup: bool = True) -> bytes:
        resp = self._request("GET", scid, subpath)
        resp.raise_for_status()
        if save_backup:
            path = self.backup_snapshot(scid, subpath, resp.content)
            print(f"Backed up {len(resp.content)} bytes to {path}")
        return resp.content

    def write_path_safe(self, scid: str, subpath: str, payload: bytes, if_match: str | None = None) -> requests.Response:
        # Always snapshot existing cloud blob first if readable
        existing = self._request("GET", scid, subpath)
        if existing.ok:
            self.backup_snapshot(scid, subpath, existing.content)
            if_match = if_match or existing.headers.get("ETag")
        return self._request("PUT", scid, subpath, if_match=if_match, body=payload)


def device_code_login(client_id: str) -> str:
    resp = requests.post(
        "https://login.microsoftonline.com/consumers/oauth2/v2.0/devicecode",
        data={"client_id": client_id, "scope": "XboxLive.signin offline_access"},
        timeout=20,
    )
    resp.raise_for_status()
    dc = resp.json()
    print(dc["message"])
    interval = int(dc.get("interval", 5))
    while True:
        time.sleep(interval)
        tok = requests.post(
            "https://login.microsoftonline.com/consumers/oauth2/v2.0/token",
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "client_id": client_id,
                "device_code": dc["device_code"],
            },
            timeout=20,
        )
        body = tok.json()
        if tok.ok and "access_token" in body:
            return body["access_token"]
        err = body.get("error")
        if err == "authorization_pending":
            continue
        if err == "slow_down":
            interval += 5
            continue
        raise RuntimeError(f"OAuth failed: {body}")


def authenticate_xbox(msa_token: str, signer: XboxPoPSigner, relying_party: str = RELYING_PARTY) -> tuple[str, str, str]:
    dev_path = "/device/authenticate"
    dev_body = json.dumps({
        "Properties": {
            "AuthMethod": "ProofOfPossession",
            "Id": signer.device_id,
            "DeviceType": "Win32",
            "Version": "10.0.22631",
            "ProofKey": signer.jwk,
        },
        "RelyingParty": "http://auth.xboxlive.com",
        "TokenType": "JWT",
    }).encode("utf-8")
    dev_resp = requests.post(
        f"https://device.auth.xboxlive.com{dev_path}",
        headers={
            "Content-Type": "application/json",
            "x-xbl-contract-version": "1",
            "Signature": signer.sign("POST", dev_path, "", dev_body),
        },
        data=dev_body,
        timeout=20,
    )
    dev_token = dev_resp.json().get("Token") if dev_resp.ok else None

    user_path = "/user/authenticate"
    user_body = json.dumps({
        "Properties": {
            "AuthMethod": "RPS",
            "SiteName": "user.auth.xboxlive.com",
            "RpsTicket": f"d={msa_token}",
        },
        "RelyingParty": "http://auth.xboxlive.com",
        "TokenType": "JWT",
    }).encode("utf-8")
    user_resp = requests.post(
        f"https://user.auth.xboxlive.com{user_path}",
        headers={
            "Content-Type": "application/json",
            "x-xbl-contract-version": "1",
            "Signature": signer.sign("POST", user_path, "", user_body),
        },
        data=user_body,
        timeout=20,
    )
    user_resp.raise_for_status()
    user_token = user_resp.json()["Token"]

    props = {"SandboxId": "RETAIL", "UserTokens": [user_token]}
    if dev_token:
        props["DeviceToken"] = dev_token

    xsts_path = "/xsts/authorize"
    xsts_body = json.dumps({
        "Properties": props,
        "RelyingParty": relying_party,
        "TokenType": "JWT",
    }).encode("utf-8")
    xsts_resp = requests.post(
        f"https://xsts.auth.xboxlive.com{xsts_path}",
        headers={
            "Content-Type": "application/json",
            "x-xbl-contract-version": "1",
            "Signature": signer.sign("POST", xsts_path, "", xsts_body),
        },
        data=xsts_body,
        timeout=20,
    )
    xsts_resp.raise_for_status()
    data = xsts_resp.json()
    xui = data["DisplayClaims"]["xui"][0]
    return xui["xid"], xui["uhs"], data["Token"]


if __name__ == "__main__":
    client_id = os.environ["XBOX_OAUTH_CLIENT_ID"]
    signer = XboxPoPSigner()
    msa = device_code_login(client_id)
    xuid, uhs, xsts = authenticate_xbox(msa, signer)
    client = ConnectedStorageClient(xuid, uhs, xsts, signer)
    print(f"Authenticated XUID={xuid} SCID={DEFAULT_SCID}")
    # Inspect container root read-only first:
    # print(client._request("GET", DEFAULT_SCID, "").status_code)
`;

  const csharpWam = `// TargetFramework: net8.0-windows10.0.19041.0
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Windows.Security.Authentication.Web.Core;
using Windows.Security.Credentials;

public sealed record XboxPoPSession(string Xuid, string Uhs, string XstsToken, string DeviceId, ECDsa SigningKey);

public static class XboxAuthWam
{
    private const long FiletimeEpochOffsetSeconds = 11644473600L;
    private static readonly HttpClient Http = new();

    public static async Task<string> AcquireMsaTokenAsync(string clientId, string scope = "XboxLive.signin offline_access")
    {
        var provider = await WebAuthenticationCoreManager.FindAccountProviderAsync(
            "https://login.microsoft.com", "consumers")
            ?? throw new InvalidOperationException("Microsoft account provider unavailable.");

        var request = new WebTokenRequest(provider, scope, clientId);
        var result = await WebAuthenticationCoreManager.GetTokenSilentlyAsync(request);
        if (result.ResponseStatus != WebTokenRequestStatus.Success)
        {
            result = await WebAuthenticationCoreManager.RequestTokenAsync(request);
        }
        if (result.ResponseStatus != WebTokenRequestStatus.Success || result.ResponseData.Count == 0)
            throw new InvalidOperationException($"WAM auth failed: {result.ResponseStatus}");

        return result.ResponseData[0].Token;
    }

    public static string SignXboxRequest(ECDsa key, string method, string pathAndQuery, string authHeader, byte[] body)
    {
        byte[] policy = [0x00, 0x00, 0x00, 0x01];
        long filetime = (DateTimeOffset.UtcNow.ToUnixTimeSeconds() + FiletimeEpochOffsetSeconds) * 10_000_000L;
        byte[] ts = BitConverter.GetBytes(System.Buffers.Binary.BinaryPrimitives.ReverseEndianness(filetime));

        using var ms = new MemoryStream();
        ms.Write(policy); ms.WriteByte(0);
        ms.Write(ts); ms.WriteByte(0);
        ms.Write(Encoding.UTF8.GetBytes(method.ToUpperInvariant())); ms.WriteByte(0);
        ms.Write(Encoding.UTF8.GetBytes(pathAndQuery)); ms.WriteByte(0);
        ms.Write(Encoding.UTF8.GetBytes(authHeader)); ms.WriteByte(0);
        ms.Write(body); ms.WriteByte(0);

        // .NET IEEE P1363 format emits raw 64-byte R || S directly
        byte[] rawSig = key.SignData(ms.ToArray(), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        var finalBlob = new byte[policy.Length + ts.Length + rawSig.Length];
        Buffer.BlockCopy(policy, 0, finalBlob, 0, policy.Length);
        Buffer.BlockCopy(ts, 0, finalBlob, 4, ts.Length);
        Buffer.BlockCopy(rawSig, 0, finalBlob, 12, rawSig.Length);
        return Convert.ToBase64String(finalBlob);
    }

    public static async Task<XboxPoPSession> ExchangeTokensAsync(string msaToken, string relyingParty = "${relyingParty}")
    {
        var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = ecdsa.ExportParameters(false);
        string deviceId = "{" + Guid.NewGuid().ToString().ToUpperInvariant() + "}";
        static string B64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        // 1. Device Token (PoP)
        string devPath = "/device/authenticate";
        byte[] devBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            Properties = new
            {
                AuthMethod = "ProofOfPossession",
                Id = deviceId,
                DeviceType = "Win32",
                Version = "10.0.22631",
                ProofKey = new { kty = "EC", crv = "P-256", x = B64Url(p.Q.X!), y = B64Url(p.Q.Y!), alg = "ES256", use = "sig" }
            },
            RelyingParty = "http://auth.xboxlive.com",
            TokenType = "JWT"
        });
        using var devReq = new HttpRequestMessage(HttpMethod.Post, "https://device.auth.xboxlive.com" + devPath)
        { Content = new ByteArrayContent(devBytes) };
        devReq.Content.Headers.ContentType = new("application/json");
        devReq.Headers.Add("x-xbl-contract-version", "1");
        devReq.Headers.Add("Signature", SignXboxRequest(ecdsa, "POST", devPath, "", devBytes));
        var devResp = await Http.SendAsync(devReq);
        string? devToken = devResp.IsSuccessStatusCode
            ? JsonDocument.Parse(await devResp.Content.ReadAsStringAsync()).RootElement.GetProperty("Token").GetString()
            : null;

        // 2. User Token
        string userPath = "/user/authenticate";
        byte[] userBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            Properties = new { AuthMethod = "RPS", SiteName = "user.auth.xboxlive.com", RpsTicket = $"d={msaToken}" },
            RelyingParty = "http://auth.xboxlive.com",
            TokenType = "JWT"
        });
        using var userReq = new HttpRequestMessage(HttpMethod.Post, "https://user.auth.xboxlive.com" + userPath)
        { Content = new ByteArrayContent(userBytes) };
        userReq.Content.Headers.ContentType = new("application/json");
        userReq.Headers.Add("x-xbl-contract-version", "1");
        userReq.Headers.Add("Signature", SignXboxRequest(ecdsa, "POST", userPath, "", userBytes));
        var userResp = await Http.SendAsync(userReq);
        userResp.EnsureSuccessStatusCode();
        string userToken = JsonDocument.Parse(await userResp.Content.ReadAsStringAsync()).RootElement.GetProperty("Token").GetString()!;

        // 3. XSTS Token
        string xstsPath = "/xsts/authorize";
        var props = new Dictionary<string, object> { ["SandboxId"] = "RETAIL", ["UserTokens"] = new[] { userToken } };
        if (devToken is not null) props["DeviceToken"] = devToken;
        byte[] xstsBytes = JsonSerializer.SerializeToUtf8Bytes(new { Properties = props, RelyingParty = relyingParty, TokenType = "JWT" });
        using var xstsReq = new HttpRequestMessage(HttpMethod.Post, "https://xsts.auth.xboxlive.com" + xstsPath)
        { Content = new ByteArrayContent(xstsBytes) };
        xstsReq.Content.Headers.ContentType = new("application/json");
        xstsReq.Headers.Add("x-xbl-contract-version", "1");
        xstsReq.Headers.Add("Signature", SignXboxRequest(ecdsa, "POST", xstsPath, "", xstsBytes));
        var xstsResp = await Http.SendAsync(xstsReq);
        xstsResp.EnsureSuccessStatusCode();
        using var xstsDoc = JsonDocument.Parse(await xstsResp.Content.ReadAsStringAsync());
        var xui = xstsDoc.RootElement.GetProperty("DisplayClaims").GetProperty("xui")[0];
        return new XboxPoPSession(
            xui.GetProperty("xid").GetString()!,
            xui.GetProperty("uhs").GetString()!,
            xstsDoc.RootElement.GetProperty("Token").GetString()!,
            deviceId,
            ecdsa);
    }
}
`;

  const csharpStorage = `// Direct Connected Storage REST client with mandatory finally lock release
using System.Security.Cryptography;

public sealed class ConnectedStorageClient(XboxPoPSession session)
{
    private static readonly HttpClient Http = new();
    public string ContractVersion { get; set; } = "${contract}";
    public string PackageFamilyName { get; set; } = "${pfn}";

    public async Task<HttpResponseMessage> SendAsync(
        HttpMethod method,
        string scid,
        string subpath,
        byte[]? body = null,
        string? ifMatch = null,
        string contentType = "application/octet-stream")
    {
        string clean = subpath.TrimStart('/');
        string path = $"/connectedstorage/users/xuid({session.Xuid})/scids/{scid.ToLowerInvariant()}"
            + (string.IsNullOrEmpty(clean) ? "" : $"/{clean}");
        string auth = $"XBL3.0 x={session.Uhs};{session.XstsToken}";
        byte[] payload = body ?? [];

        var req = new HttpRequestMessage(method, "https://titlestorage.xboxlive.com" + path);
        req.Headers.TryAddWithoutValidation("Authorization", auth);
        req.Headers.Add("x-xbl-contract-version", ContractVersion);
        req.Headers.Add("Signature", XboxAuthWam.SignXboxRequest(session.SigningKey, method.Method, path, auth, payload));
        if (!string.IsNullOrWhiteSpace(PackageFamilyName))
            req.Headers.Add("x-xbl-pfn", PackageFamilyName);
        if (!string.IsNullOrWhiteSpace(ifMatch))
            req.Headers.TryAddWithoutValidation("If-Match", ifMatch);
        if (method == HttpMethod.Put)
        {
            req.Content = new ByteArrayContent(payload);
            req.Content.Headers.ContentType = new(contentType);
        }
        return await Http.SendAsync(req);
    }

    public async Task ExecuteWithLockAsync(string scid, Func<string?, Task> action)
    {
        using var lockResp = await SendAsync(HttpMethod.Put, scid, "lock");
        lockResp.EnsureSuccessStatusCode();
        string? etag = lockResp.Headers.ETag?.Tag;
        try
        {
            await action(etag);
        }
        finally
        {
            using var unlockResp = await SendAsync(HttpMethod.Delete, scid, "lock", ifMatch: etag);
            // Always verify lock release in logs/UI to avoid stale 423 locks on console
        }
    }

    public static async Task<string> BackupWithSha256Async(string dir, string label, byte[] data)
    {
        Directory.CreateDirectory(dir);
        string stamp = DateTime.UtcNow.ToString("yyyyMMddTHHmmssZ");
        string sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        string path = Path.Combine(dir, $"{label}_{stamp}_{sha[..10]}.bin");
        string tmp = path + ".tmp";
        await File.WriteAllBytesAsync(tmp, data);
        File.Move(tmp, path, overwrite: true);
        await File.WriteAllTextAsync(path + ".sha256", $"{sha}  {Path.GetFileName(path)}\\n");
        return path;
    }
}
`;

  const wgsParserPy = `"""
Strict WGS containers.index parser and atomic writer guard.
Always assert remaining == 0 before modifying or syncing back to GamingServices.
"""

from datetime import datetime, timezone
from pathlib import Path
import os
import struct
import uuid

FILETIME_DIFF = 116444736000000000

def filetime_to_dt(ft: int):
    return None if ft == 0 else datetime.fromtimestamp((ft - FILETIME_DIFF) / 10_000_000, tz=timezone.utc)

def read_utf16(buf: bytes, pos: int) -> tuple[str, int]:
    (char_len,) = struct.unpack_from("<I", buf, pos)
    pos += 4
    end = pos + char_len * 2
    return buf[pos:end].decode("utf-16le").rstrip("\\x00"), end

def parse_containers_index(path: Path) -> dict:
    data = path.read_bytes()
    pos = 0
    version, count, header_unk = struct.unpack_from("<III", data, pos); pos += 12
    name, pos = read_utf16(data, pos)
    aum_id, pos = read_utf16(data, pos)
    (ts_raw,) = struct.unpack_from("<Q", data, pos); pos += 8
    (unk2,) = struct.unpack_from("<I", data, pos); pos += 4
    idx_id, pos = read_utf16(data, pos)
    (unk_qword,) = struct.unpack_from("<Q", data, pos); pos += 8

    entries = []
    for _ in range(count):
        c_name, pos = read_utf16(data, pos)
        c_alt, pos = read_utf16(data, pos)
        c_meta, pos = read_utf16(data, pos)
        (blob_num, c_unk) = struct.unpack_from("<BI", data, pos); pos += 5
        guid = uuid.UUID(bytes_le=data[pos:pos+16]); pos += 16
        (c_ts, c_unk64, c_size) = struct.unpack_from("<QQQ", data, pos); pos += 24
        entries.append({
            "name": c_name, "alt_name": c_alt, "meta": c_meta,
            "blob_number": blob_num, "guid": str(guid).upper(),
            "modified": str(filetime_to_dt(c_ts)), "size": c_size,
        })

    remaining = len(data) - pos
    if remaining != 0:
        raise ValueError(f"Trailing bytes ({remaining}) detected — schema differs for this game!")
    return {"version": version, "name": name, "aum_id": aum_id, "entries": entries}

def atomic_write(target: Path, payload: bytes) -> None:
    tmp = target.with_suffix(target.suffix + ".tmp")
    with tmp.open("wb") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, target)
`;

  return [
    {
      id: 'python-client',
      filename: 'connected_storage_client.py',
      language: 'python',
      description: 'Standalone Python Direct Connected Storage REST client with OAuth device-code sign-in, ECDSA P-256 PoP signing, lock context manager, and SHA-256 backups.',
      code: pythonClient,
    },
    {
      id: 'csharp-wam',
      filename: 'XboxAuthWam.cs',
      language: 'csharp',
      description: 'Windows .NET 8 WAM broker authentication (passwordless) + ECDSA P-256 Xbox Signature generator + XASU/XSTS exchange.',
      code: csharpWam,
    },
    {
      id: 'csharp-storage',
      filename: 'ConnectedStorageClient.cs',
      language: 'csharp',
      description: 'Direct titlestorage.xboxlive.com/connectedstorage REST wrapper with try/finally lock safety and atomic SHA-256 backup snapshots.',
      code: csharpStorage,
    },
    {
      id: 'python-wgs',
      filename: 'wgs_parser.py',
      language: 'python',
      description: 'Strict containers.index binary parser (verifies remaining bytes == 0) plus fsync atomic file replacement helper for local wgs sync.',
      code: wgsParserPy,
    },
  ];
}
