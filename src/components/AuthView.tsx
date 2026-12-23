import React, { useEffect, useRef, useState } from 'react';
import { ExternalLink, LogOut, ShieldCheck, RefreshCw, MonitorCheck, KeyRound } from 'lucide-react';
import {
  exchangeXsts,
  fetchWindowsXboxStatus,
  importXblHeader,
  linkWindowsXboxApp,
  pollDeviceCode,
  SessionSummary,
  startDeviceCode,
  WindowsXboxStatus,
} from '../lib/api';

interface AuthViewProps {
  summary: SessionSummary | null;
  onSummaryUpdate: (summary: SessionSummary) => void;
  onResetSession: () => Promise<void>;
}

export function AuthView({ summary, onSummaryUpdate, onResetSession }: AuthViewProps) {
  const [devicePrompt, setDevicePrompt] = useState<{
    userCode: string;
    verificationUri: string;
    expiresIn: number;
    interval: number;
    message: string;
  } | null>(null);
  const [polling, setPolling] = useState(false);
  const [relyingParty, setRelyingParty] = useState('http://xboxlive.com');
  const [sandboxId, setSandboxId] = useState('RETAIL');
  const [rpsPrefix, setRpsPrefix] = useState<'d=' | 't='>('d=');
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [lastExchange, setLastExchange] = useState<{
    relyingParty: string;
    xuid: string;
    gamertag: string | null;
    uhsPreview: string;
    expiresAt: string | null;
    usedDeviceToken: boolean;
  } | null>(null);

  const [winStatus, setWinStatus] = useState<WindowsXboxStatus | null>(null);
  const [checkingWin, setCheckingWin] = useState(false);
  const [xblHeaderInput, setXblHeaderInput] = useState('');
  const [xblOptionalXuid, setXblOptionalXuid] = useState('');

  const pollTimer = useRef<number | null>(null);

  useEffect(() => {
    void refreshWindowsStatus();
    return () => {
      if (pollTimer.current) window.clearTimeout(pollTimer.current);
    };
  }, []);

  async function refreshWindowsStatus() {
    setCheckingWin(true);
    try {
      const st = await fetchWindowsXboxStatus();
      setWinStatus(st);
    } catch {
      // ignore if session not ready yet
    } finally {
      setCheckingWin(false);
    }
  }

  async function handleLinkWindowsXbox() {
    setErrorMsg(null);
    setStatusMsg(null);
    setBusy(true);
    try {
      const res = await linkWindowsXboxApp({ relyingParty, sandboxId, rpsPrefix });
      onSummaryUpdate(res.summary);
      setLastExchange(res.exchange);
      setStatusMsg(
        `Linked Windows Xbox account ${res.exchange.gamertag || res.account || res.exchange.xuid} via Web Account Manager.`
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to link Windows Xbox app session.');
    } finally {
      setBusy(false);
    }
  }

  async function handleImportXblHeader() {
    setErrorMsg(null);
    setStatusMsg(null);
    setBusy(true);
    try {
      const res = await importXblHeader({
        authHeader: xblHeaderInput.trim(),
        xuid: xblOptionalXuid.trim() || undefined,
      });
      onSummaryUpdate(res.summary);
      setXblHeaderInput('');
      setStatusMsg(
        res.imported.warning ||
          `Imported XBL3.0 session for ${res.imported.gamertag || res.imported.xuid || res.imported.uhsPreview}. Ready to Auto-Pull Saves.`
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to import XBL3.0 header.');
    } finally {
      setBusy(false);
    }
  }

  function stopPolling() {
    if (pollTimer.current) {
      window.clearTimeout(pollTimer.current);
      pollTimer.current = null;
    }
    setPolling(false);
  }

  async function beginPollLoop(delayMs: number) {
    pollTimer.current = window.setTimeout(async () => {
      try {
        const res = await pollDeviceCode();
        onSummaryUpdate(res.summary);
        if (res.status === 'authorized') {
          setPolling(false);
          setDevicePrompt(null);
          setStatusMsg('Microsoft account linked in server memory. Run XSTS exchange below.');
          return;
        }
        if (res.status === 'pending') {
          setStatusMsg(res.message || 'Waiting for sign-in confirmation...');
          void beginPollLoop(delayMs);
          return;
        }
        if (res.status === 'slow_down') {
          setStatusMsg(res.message || 'Slowing down poll interval...');
          void beginPollLoop(delayMs + 5000);
          return;
        }
        setPolling(false);
        setErrorMsg(res.message || 'Device code authorization failed.');
      } catch (err) {
        setPolling(false);
        setErrorMsg(err instanceof Error ? err.message : 'Polling error.');
      }
    }, delayMs);
  }

  async function handleStartDeviceCode() {
    setErrorMsg(null);
    setStatusMsg(null);
    setBusy(true);
    try {
      const dc = await startDeviceCode();
      setDevicePrompt(dc);
      setPolling(true);
      setStatusMsg('Approve the code in your browser using Microsoft authentication or Windows Hello.');
      void beginPollLoop(Math.max(dc.interval, 3) * 1000);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to start device code flow.');
    } finally {
      setBusy(false);
    }
  }

  async function handleExchangeXsts() {
    setErrorMsg(null);
    setStatusMsg(null);
    setBusy(true);
    try {
      const res = await exchangeXsts({ relyingParty, sandboxId, rpsPrefix });
      onSummaryUpdate(res.summary);
      setLastExchange(res.exchange);
      setStatusMsg(
        `Acquired XSTS token for ${res.exchange.gamertag || res.exchange.xuid}` +
          (res.exchange.usedDeviceToken ? ' with Proof-of-Possession Device Token.' : ' (without Device Token).')
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'XSTS exchange failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[#f4fced]">
            Session & Token Exchange
          </h1>
          <p className="mt-1 text-sm text-[#9eb58c] max-w-3xl">
            Authenticate without entering a password using Microsoft OAuth 2.0 Device Code flow.
            All access tokens and ephemeral ECDSA P-256 keys stay exclusively in server memory.
          </p>
        </div>
        <button
          type="button"
          onClick={async () => {
            stopPolling();
            setDevicePrompt(null);
            setLastExchange(null);
            setStatusMsg(null);
            setErrorMsg(null);
            await onResetSession();
          }}
          className="xbox-btn-glass inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md whitespace-nowrap shrink-0 self-start"
        >
          <LogOut className="w-3.5 h-3.5" />
          Reset Session
        </button>
      </div>

      {/* Session State Matrix */}
      <section className="xbox-glass grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 rounded-xl divide-y sm:divide-y-0 sm:divide-x divide-lime-400/12">
        <div className="p-4">
          <div className="text-xs text-[#88a373]">MSA OAuth Token</div>
          <div className={`mt-1 text-sm font-semibold ${summary?.hasMsaToken ? 'text-[#b6f746]' : 'text-[#edf5e6]'}`}>
            {summary?.hasMsaToken ? 'Held server-side' : 'Not signed in'}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-[#88a373]">PoP Device Key (P-256)</div>
          <div className="mt-1 text-sm font-semibold text-[#edf5e6] font-mono truncate">
            {summary?.deviceId ? summary.deviceId.slice(1, 14) + '...' : 'Initializing'}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-[#88a373]">XSTS Authorization</div>
          <div className={`mt-1 text-sm font-semibold ${summary?.hasXstsToken ? 'text-[#b6f746]' : 'text-[#edf5e6]'}`}>
            {summary?.hasXstsToken ? `Active (${summary.gamertag || summary.xuid})` : 'Pending exchange'}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-[#88a373]">Server Client ID</div>
          <div className={`mt-1 text-sm font-semibold ${summary?.serverClientIdConfigured ? 'text-[#b6f746]' : 'text-amber-300'}`}>
            {summary?.serverClientIdConfigured ? 'Configured in env' : 'Not set in env'}
          </div>
        </div>
      </section>

      {/* Windows Xbox App Link (WAM) */}
      <section className="xbox-glass rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1 max-w-2xl">
            <h2 className="text-sm font-semibold text-[#f1fae7] inline-flex items-center gap-2">
              <MonitorCheck className="w-4 h-4 text-[#b6f746]" />
              Link Signed-In Windows Xbox App (WAM)
            </h2>
            <p className="text-xs text-[#9cb48a] leading-relaxed">
              Detects the official Windows Xbox app (<span className="font-mono text-[#c9f77e]">Microsoft.GamingApp</span>),
              Gaming Services, and local <span className="font-mono text-[#c9f77e]">SystemAppData\wgs</span> caches,
              then links your already-signed-in account via Windows Web Account Manager (<span className="font-mono text-[#c9f77e]">WebAuthenticationCoreManager</span>) — no password entry or credential scraping.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={refreshWindowsStatus}
              disabled={checkingWin || busy}
              className="xbox-btn-glass inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md whitespace-nowrap"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${checkingWin ? 'animate-spin' : ''}`} />
              Check PC
            </button>
            <button
              type="button"
              onClick={handleLinkWindowsXbox}
              disabled={busy || !winStatus?.isWindows}
              className="xbox-btn-primary px-4 py-2 text-xs font-semibold rounded-md whitespace-nowrap"
            >
              Link Windows Xbox App
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <div className="p-3 rounded-lg border border-lime-400/12 bg-[#050803]/60">
            <div className="text-[#88a373]">Environment</div>
            <div className="mt-0.5 font-mono text-[#edf5e6] truncate">
              {winStatus ? winStatus.osSummary : 'Checking...'}
            </div>
          </div>
          <div className="p-3 rounded-lg border border-lime-400/12 bg-[#050803]/60">
            <div className="text-[#88a373]">Xbox App</div>
            <div className={`mt-0.5 font-medium truncate ${winStatus?.xboxAppInstalled ? 'text-[#b6f746]' : 'text-[#cbe0ba]'}`}>
              {winStatus?.xboxAppInstalled ? `Installed (${winStatus.xboxAppVersion || 'ok'})` : 'Not detected'}
            </div>
          </div>
          <div className="p-3 rounded-lg border border-lime-400/12 bg-[#050803]/60">
            <div className="text-[#88a373]">Gaming Services</div>
            <div className={`mt-0.5 font-medium truncate ${winStatus?.gamingServicesRunning ? 'text-[#b6f746]' : 'text-[#cbe0ba]'}`}>
              {winStatus?.gamingServicesRunning
                ? 'Running'
                : winStatus?.gamingServicesInstalled
                  ? 'Installed (stopped)'
                  : 'Not detected'}
            </div>
          </div>
          <div className="p-3 rounded-lg border border-lime-400/12 bg-[#050803]/60">
            <div className="text-[#88a373]">Local WGS Caches</div>
            <div className="mt-0.5 font-mono tabular-nums text-[#edf5e6]">
              {winStatus ? `${winStatus.localWgsCount} package(s)` : '—'}
            </div>
          </div>
        </div>

        {winStatus?.message && (
          <p className="text-xs text-[#9eb58c]">{winStatus.message}</p>
        )}
      </section>

      {/* Import XBL3.0 Session Header */}
      <section className="xbox-glass rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1 max-w-2xl">
            <h2 className="text-sm font-semibold text-[#f1fae7] inline-flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-[#b6f746]" />
              Import Existing XBL3.0 Session Header
            </h2>
            <p className="text-xs text-[#9cb48a]">
              Already have an active <span className="font-mono text-[#c9f77e]">XBL3.0 x=&lt;uhs&gt;;&lt;token&gt;</span> header from your own Xbox session?
              Paste it below to load it strictly into server memory (never saved to disk or browser storage) and resolve your XUID automatically.
            </p>
          </div>
          <button
            type="button"
            onClick={handleImportXblHeader}
            disabled={busy || !xblHeaderInput.trim()}
            className="xbox-btn-glass px-4 py-2 text-xs font-medium rounded-md whitespace-nowrap shrink-0"
          >
            Import Header
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <label className="md:col-span-2 block space-y-1.5">
            <span className="text-xs font-medium text-[#b5cca2]">Authorization Header (masked)</span>
            <input
              type="password"
              value={xblHeaderInput}
              onChange={(e) => setXblHeaderInput(e.target.value)}
              placeholder="XBL3.0 x=uhs;eyJ..."
              autoComplete="off"
              className="xbox-input w-full px-3 py-2 text-xs font-mono rounded-md"
            />
          </label>
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-[#b5cca2]">XUID Override (optional)</span>
            <input
              type="text"
              value={xblOptionalXuid}
              onChange={(e) => setXblOptionalXuid(e.target.value)}
              placeholder="Auto-resolved if blank"
              className="xbox-input w-full px-3 py-2 text-xs font-mono tabular-nums rounded-md"
            />
          </label>
        </div>
      </section>

      {/* Step 1: Device Code */}
      <section className="xbox-glass rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-[#f1fae7]">1. Microsoft Device Code Sign-In</h2>
            <p className="mt-1 text-xs text-[#9cb48a] max-w-2xl">
              Calls <span className="font-mono text-[#c9f77e]">login.microsoftonline.com/consumers/oauth2/v2.0/devicecode</span>{' '}
              using your server environment&apos;s <span className="font-mono text-[#c9f77e]">XBOX_OAUTH_CLIENT_ID</span>{' '}
              (public client, no secret needed). On Windows desktop builds, use the C# WAM broker in the
              Windows Source Pack tab instead.
            </p>
          </div>
          <button
            type="button"
            onClick={handleStartDeviceCode}
            disabled={busy || polling}
            className="xbox-btn-primary px-4 py-2 text-xs font-semibold rounded-md whitespace-nowrap shrink-0"
          >
            {polling ? 'Waiting for browser...' : 'Start Device Code Flow'}
          </button>
        </div>

        {devicePrompt && (
          <div className="border border-lime-300/35 bg-lime-950/35 rounded-md p-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
            <div className="space-y-1">
              <div className="text-xs text-[#d6f5a3]">Enter this verification code at Microsoft:</div>
              <div className="text-2xl font-mono font-semibold tracking-wider text-[#f5ffee]">
                {devicePrompt.userCode}
              </div>
              <div className="text-xs text-[#b5d68a]">{devicePrompt.message}</div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <a
                href={devicePrompt.verificationUri}
                target="_blank"
                rel="noopener noreferrer"
                className="xbox-btn-primary inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-md whitespace-nowrap"
              >
                Open verification page
                <ExternalLink className="w-3.5 h-3.5" />
              </a>
              <button
                type="button"
                onClick={stopPolling}
                className="xbox-btn-glass px-3 py-2 text-xs font-medium rounded-md whitespace-nowrap"
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {!summary?.serverClientIdConfigured && (
          <div className="text-xs text-[#9cb48a] border-t border-lime-400/12 pt-3">
            Set <span className="font-mono text-[#e8f8d6]">XBOX_OAUTH_CLIENT_ID</span> in your runtime secrets
            (or local <span className="font-mono text-[#e8f8d6]">.env</span>) to enable browser Device Code sign-in. You can still
            use the PoP Signature Preview, WGS Inspector, and downloadable Windows C#/Python source pack immediately.
          </div>
        )}
      </section>

      {/* Step 2: XASU -> XSTS */}
      <section className="xbox-glass rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-[#f1fae7]">2. Device Token, XASU & XSTS Exchange</h2>
            <p className="mt-1 text-xs text-[#9cb48a] max-w-2xl">
              Signs requests with the session&apos;s ES256 Proof-of-Possession keypair against{' '}
              <span className="font-mono text-[#c9f77e]">device.auth.xboxlive.com</span>,{' '}
              <span className="font-mono text-[#c9f77e]">user.auth.xboxlive.com</span>, and{' '}
              <span className="font-mono text-[#c9f77e]">xsts.auth.xboxlive.com</span>.
            </p>
          </div>
          <button
            type="button"
            onClick={handleExchangeXsts}
            disabled={busy || !summary?.hasMsaToken}
            className="xbox-btn-glass inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
            Acquire XSTS Token
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-[#b5cca2]">Relying Party</span>
            <select
              value={relyingParty}
              onChange={(e) => setRelyingParty(e.target.value)}
              className="xbox-input w-full px-3 py-2 text-xs font-mono rounded-md"
            >
              <option value="http://xboxlive.com">http://xboxlive.com (Title Hub + standard)</option>
              <option value="https://xboxlive.com">https://xboxlive.com</option>
              <option value="http://titlestorage.xboxlive.com">http://titlestorage.xboxlive.com</option>
            </select>
          </label>
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-[#b5cca2]">Sandbox ID</span>
            <input
              type="text"
              value={sandboxId}
              onChange={(e) => setSandboxId(e.target.value)}
              className="xbox-input w-full px-3 py-2 text-xs font-mono rounded-md"
            />
          </label>
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-[#b5cca2]">RPS Ticket Prefix</span>
            <select
              value={rpsPrefix}
              onChange={(e) => setRpsPrefix(e.target.value === 't=' ? 't=' : 'd=')}
              className="xbox-input w-full px-3 py-2 text-xs font-mono rounded-md"
            >
              <option value="d=">d= (RPS / MSA ticket)</option>
              <option value="t=">t= (Compact OAuth ticket)</option>
            </select>
          </label>
        </div>

        {lastExchange && (
          <div className="border-t border-lime-400/12 pt-4 flex items-start gap-2.5 text-xs text-[#dcefd0]">
            <ShieldCheck className="w-4 h-4 text-[#b6f746] mt-0.5 shrink-0" />
            <div className="font-mono space-y-0.5">
              <div>
                XUID: {lastExchange.xuid} · Gamertag: {lastExchange.gamertag || '—'} · UHS: {lastExchange.uhsPreview}
              </div>
              <div className="text-[#8eaa78]">
                Relying Party: {lastExchange.relyingParty} · Device Token: {lastExchange.usedDeviceToken ? 'Attached' : 'Not attached'} · Expires: {lastExchange.expiresAt || '—'}
              </div>
            </div>
          </div>
        )}
      </section>

      {statusMsg && (
        <div className="p-3 rounded-md border border-lime-300/30 bg-lime-950/35 text-xs text-[#dcffa0]">
          {statusMsg}
        </div>
      )}
      {errorMsg && (
        <div className="p-3 rounded-md border border-red-400/35 bg-red-950/50 text-xs text-red-200">
          {errorMsg}
        </div>
      )}
    </div>
  );
}
