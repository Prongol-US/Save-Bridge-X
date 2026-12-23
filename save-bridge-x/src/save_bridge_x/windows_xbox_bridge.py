"""Windows Xbox App & Web Account Manager (WAM) session bridge for save-bridge-x.

Security & Design Notes:
- Strictly uses official Windows OS APIs (``Get-AppxPackage``, ``Get-Service``, and
  WinRT ``WebAuthenticationCoreManager``) plus read-only local ``SystemAppData\\wgs`` scanning.
- Does NOT scrape browser cookies, decrypt DPAPI blobs from other applications, or ask for
  raw Microsoft account passwords.
- Never hardcodes Microsoft first-party OAuth client IDs. Pass ``client_id`` or set
  ``SAVE_BRIDGE_X_CLIENT_ID`` (or ``XBOX_OAUTH_CLIENT_ID``) in your environment.
- Never interpolates user-controlled values into PowerShell command strings; values are
  passed exclusively via environment variables to the subprocess.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
import platform
import re
import subprocess
import sys
from typing import Any

from .wgs_parser import scan_wgs_packages
from .xbox_client import XboxClientError, resolve_client_id

_XBL_HEADER_RE = re.compile(
    r"^(?:XBL3\.0\s+x=)?([A-Za-z0-9+/=_\-]{4,128});([A-Za-z0-9._+/=_\-]{16,8192})$"
)
_PS_TIMEOUT_SECONDS = 25


@dataclass(frozen=True)
class WindowsXboxEnvironment:
    """Snapshot of the local Windows Xbox App and Gaming Services installation."""

    is_windows: bool
    os_summary: str
    xbox_app_installed: bool
    xbox_app_version: str | None
    gaming_services_installed: bool
    gaming_services_version: str | None
    gaming_services_running: bool
    wam_available: bool
    local_wgs_count: int
    local_wgs_packages: list[dict[str, Any]]
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "isWindows": self.is_windows,
            "osSummary": self.os_summary,
            "xboxAppInstalled": self.xbox_app_installed,
            "xboxAppVersion": self.xbox_app_version,
            "gamingServicesInstalled": self.gaming_services_installed,
            "gamingServicesVersion": self.gaming_services_version,
            "gamingServicesRunning": self.gaming_services_running,
            "wamAvailable": self.wam_available,
            "localWgsCount": self.local_wgs_count,
            "localWgsPackages": self.local_wgs_packages,
            "message": self.message,
        }


def parse_xbl_authorization_header(raw_header: str) -> tuple[str, str]:
    """Validate and split an ``XBL3.0 x=<uhs>;<xsts_token>`` header (or ``<uhs>;<token>``)."""
    cleaned = raw_header.strip()
    if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        raise XboxClientError("Authorization header contains forbidden control characters.")
    match = _XBL_HEADER_RE.match(cleaned)
    if not match:
        raise XboxClientError(
            "Invalid XBL header format. Expected 'XBL3.0 x=<uhs>;<xsts_token>' (no surrounding quotes)."
        )
    return match.group(1), match.group(2)


# Static PowerShell probe — zero user input interpolated.
_DETECT_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$xboxApp = Get-AppxPackage -Name 'Microsoft.GamingApp' | Select-Object -First 1
$gsPkg = Get-AppxPackage -Name 'Microsoft.GamingServices' | Select-Object -First 1
$gsSvc = Get-Service -Name 'GamingServices' | Select-Object -First 1
$result = @{
  xboxAppInstalled = ($null -ne $xboxApp)
  xboxAppVersion = if ($xboxApp) { [string]$xboxApp.Version } else { $null }
  gamingServicesInstalled = ($null -ne $gsPkg)
  gamingServicesVersion = if ($gsPkg) { [string]$gsPkg.Version } else { $null }
  gamingServicesRunning = ($null -ne $gsSvc -and $gsSvc.Status -eq 'Running')
}
$result | ConvertTo-Json -Compress
"""

# Static PowerShell WAM broker call — reads client ID from $env:SBX_CLIENT_ID only.
_WAM_TOKEN_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Security.Authentication.Web.Core.WebAuthenticationCoreManager, Windows.Security.Authentication.Web.Core, ContentType = WindowsRuntime]
$null = [Windows.Security.Authentication.Web.Core.WebTokenRequest, Windows.Security.Authentication.Web.Core, ContentType = WindowsRuntime]
$null = [Windows.Security.Authentication.Web.Core.WebTokenRequestResult, Windows.Security.Authentication.Web.Core, ContentType = WindowsRuntime]
$null = [Windows.Security.Credentials.WebAccountProvider, Windows.Security.Credentials, ContentType = WindowsRuntime]
$null = [Windows.Security.Authentication.Web.Core.WebTokenRequestStatus, Windows.Security.Authentication.Web.Core, ContentType = WindowsRuntime]

function Await-WinRt([object]$op, [Type]$resultType) {
  $asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() |
    Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' } |
    Select-Object -First 1).MakeGenericMethod($resultType)
  $task = $asTask.Invoke($null, @($op))
  $task.Wait() | Out-Null
  return $task.Result
}

$clientId = $env:SBX_CLIENT_ID
if ([string]::IsNullOrWhiteSpace($clientId)) {
  throw 'SAVE_BRIDGE_X_CLIENT_ID is not set.'
}

$providerOp = [Windows.Security.Authentication.Web.Core.WebAuthenticationCoreManager]::FindAccountProviderAsync('https://login.microsoft.com', 'consumers')
$provider = Await-WinRt $providerOp ([Windows.Security.Credentials.WebAccountProvider])
if ($null -eq $provider) {
  throw 'Microsoft consumer account provider was not found on this Windows system.'
}

$req = New-Object Windows.Security.Authentication.Web.Core.WebTokenRequest($provider, 'XboxLive.signin offline_access', $clientId)
$tokenOp = [Windows.Security.Authentication.Web.Core.WebAuthenticationCoreManager]::RequestTokenAsync($req)
$result = Await-WinRt $tokenOp ([Windows.Security.Authentication.Web.Core.WebTokenRequestResult])

if ($result.ResponseStatus -ne [Windows.Security.Authentication.Web.Core.WebTokenRequestStatus]::Success) {
  $errMsg = if ($result.ResponseError) { $result.ResponseError.ErrorMessage } else { [string]$result.ResponseStatus }
  throw "Windows account broker did not return a token: $errMsg"
}

$respData = $result.ResponseData | Select-Object -First 1
if ($null -eq $respData -or [string]::IsNullOrWhiteSpace($respData.Token)) {
  throw 'Windows account broker returned an empty token.'
}

@{
  accessToken = [string]$respData.Token
  userName = if ($respData.WebAccount) { [string]$respData.WebAccount.UserName } else { $null }
} | ConvertTo-Json -Compress
"""


def detect_windows_xbox_environment() -> WindowsXboxEnvironment:
    """Detect whether the local machine is Windows with Xbox App / Gaming Services / wgs caches."""
    os_summary = f"{platform.system()} {platform.release()}"
    is_windows = sys.platform == "win32"

    local_packages: list[dict[str, Any]] = []
    try:
        pkgs = scan_wgs_packages()
        local_packages = [
            {
                "packageFamilyName": p.package_family_name,
                "wgsDir": str(p.wgs_dir),
                "hasContainersIndex": p.has_containers_index,
                "totalBytes": p.total_bytes,
                "userDirCount": len(p.user_dirs),
            }
            for p in pkgs[:25]
        ]
    except Exception:
        local_packages = []

    if not is_windows:
        return WindowsXboxEnvironment(
            is_windows=False,
            os_summary=os_summary,
            xbox_app_installed=False,
            xbox_app_version=None,
            gaming_services_installed=False,
            gaming_services_version=None,
            gaming_services_running=False,
            wam_available=False,
            local_wgs_count=len(local_packages),
            local_wgs_packages=local_packages,
            message=(
                "Direct Windows Xbox App / WAM linking only runs on a Windows 10/11 PC. "
                "Launch save-bridge-x/start.bat on Windows, or use Device Code / Import XBL3.0 Header here."
            ),
        )

    xbox_installed = False
    xbox_ver: str | None = None
    gs_installed = False
    gs_ver: str | None = None
    gs_running = False
    wam_available = False

    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", _DETECT_SCRIPT],
            capture_output=True,
            text=True,
            timeout=_PS_TIMEOUT_SECONDS,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout.strip())
            xbox_installed = bool(data.get("xboxAppInstalled"))
            xbox_ver = str(data["xboxAppVersion"]) if data.get("xboxAppVersion") else None
            gs_installed = bool(data.get("gamingServicesInstalled"))
            gs_ver = str(data["gamingServicesVersion"]) if data.get("gamingServicesVersion") else None
            gs_running = bool(data.get("gamingServicesRunning"))
            wam_available = True
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        wam_available = False

    if xbox_installed and gs_running:
        msg = "Windows Xbox app and Gaming Services are installed and running."
    elif xbox_installed:
        msg = "Windows Xbox app detected. Start Gaming Services if local sync is paused."
    else:
        msg = "Windows detected, but Microsoft.GamingApp (Xbox app) was not found."

    return WindowsXboxEnvironment(
        is_windows=True,
        os_summary=os_summary,
        xbox_app_installed=xbox_installed,
        xbox_app_version=xbox_ver,
        gaming_services_installed=gs_installed,
        gaming_services_version=gs_ver,
        gaming_services_running=gs_running,
        wam_available=wam_available,
        local_wgs_count=len(local_packages),
        local_wgs_packages=local_packages,
        message=msg,
    )


def request_windows_wam_token(explicit_client_id: str | None = None) -> tuple[str, str | None]:
    """Acquire an MSA token via Windows Web Account Manager (no password entry)."""
    if sys.platform != "win32":
        raise XboxClientError(
            "Windows Web Account Manager (WAM) is only available on Windows 10/11. "
            "Run save-bridge-x/start.bat locally on your PC, or use Device Code / Import XBL3.0 Header."
        )

    client_id = resolve_client_id(explicit_client_id)
    env = os.environ.copy()
    env["SBX_CLIENT_ID"] = client_id

    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-STA", "-Command", _WAM_TOKEN_SCRIPT],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise XboxClientError(f"Failed to launch Windows account broker: {exc}") from exc

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise XboxClientError(err[:400] or "Windows account broker cancelled or failed.")

    try:
        data = json.loads(proc.stdout.strip())
    except json.JSONDecodeError as exc:
        raise XboxClientError("Windows account broker returned unexpected output.") from exc

    token = data.get("accessToken")
    if not isinstance(token, str) or not token.strip():
        raise XboxClientError("Windows account broker did not provide an access token.")
    user_name = str(data["userName"]) if isinstance(data.get("userName"), str) and data["userName"] else None
    return token.strip(), user_name
