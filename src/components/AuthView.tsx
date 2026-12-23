import React, { useEffect, useRef, useState } from 'react';
import { ExternalLink, LogOut, ShieldCheck, RefreshCw } from 'lucide-react';
import {
  exchangeXsts,
  pollDeviceCode,
  SessionSummary,
  startDeviceCode,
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

  const pollTimer = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (pollTimer.current) window.clearTimeout(pollTimer.current);
    };
  }, []);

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
      <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Session & Token Exchange
          </h1>
          <p className="mt-1 text-sm text-slate-600 max-w-3xl">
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
          className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 whitespace-nowrap shrink-0 self-start"
        >
          <LogOut className="w-3.5 h-3.5" />
          Reset Session
        </button>
      </div>

      {/* Session State Matrix */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 border border-slate-200 bg-white rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200">
        <div className="p-4">
          <div className="text-xs text-slate-500">MSA OAuth Token</div>
          <div className={`mt-1 text-sm font-semibold ${summary?.hasMsaToken ? 'text-emerald-700' : 'text-slate-900'}`}>
            {summary?.hasMsaToken ? 'Held server-side' : 'Not signed in'}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500">PoP Device Key (P-256)</div>
          <div className="mt-1 text-sm font-semibold text-slate-900 font-mono truncate">
            {summary?.deviceId ? summary.deviceId.slice(1, 14) + '...' : 'Initializing'}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500">XSTS Authorization</div>
          <div className={`mt-1 text-sm font-semibold ${summary?.hasXstsToken ? 'text-emerald-700' : 'text-slate-900'}`}>
            {summary?.hasXstsToken ? `Active (${summary.gamertag || summary.xuid})` : 'Pending exchange'}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500">Server Client ID</div>
          <div className={`mt-1 text-sm font-semibold ${summary?.serverClientIdConfigured ? 'text-emerald-700' : 'text-amber-700'}`}>
            {summary?.serverClientIdConfigured ? 'Configured in env' : 'Not set in env'}
          </div>
        </div>
      </section>

      {/* Step 1: Device Code */}
      <section className="border border-slate-200 bg-white rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">1. Microsoft Device Code Sign-In</h2>
            <p className="mt-1 text-xs text-slate-600 max-w-2xl">
              Calls <span className="font-mono">login.microsoftonline.com/consumers/oauth2/v2.0/devicecode</span>{' '}
              using your server environment&apos;s <span className="font-mono">XBOX_OAUTH_CLIENT_ID</span>{' '}
              (public client, no secret needed). On Windows desktop builds, use the C# WAM broker in the
              Windows Source Pack tab instead.
            </p>
          </div>
          <button
            type="button"
            onClick={handleStartDeviceCode}
            disabled={busy || polling}
            className="px-4 py-2 text-xs font-medium text-white bg-emerald-700 rounded-md hover:bg-emerald-800 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            {polling ? 'Waiting for browser...' : 'Start Device Code Flow'}
          </button>
        </div>

        {devicePrompt && (
          <div className="border border-emerald-200 bg-emerald-50/60 rounded-md p-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
            <div className="space-y-1">
              <div className="text-xs text-emerald-900">Enter this verification code at Microsoft:</div>
              <div className="text-2xl font-mono font-semibold tracking-wider text-slate-900">
                {devicePrompt.userCode}
              </div>
              <div className="text-xs text-emerald-800">{devicePrompt.message}</div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <a
                href={devicePrompt.verificationUri}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 whitespace-nowrap"
              >
                Open verification page
                <ExternalLink className="w-3.5 h-3.5" />
              </a>
              <button
                type="button"
                onClick={stopPolling}
                className="px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 whitespace-nowrap"
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {!summary?.serverClientIdConfigured && (
          <div className="text-xs text-slate-600 border-t border-slate-100 pt-3">
            Set <span className="font-mono text-slate-900">XBOX_OAUTH_CLIENT_ID</span> in your runtime secrets
            (or local <span className="font-mono">.env</span>) to enable browser Device Code sign-in. You can still
            use the PoP Signature Preview, WGS Inspector, and downloadable Windows C#/Python source pack immediately.
          </div>
        )}
      </section>

      {/* Step 2: XASU -> XSTS */}
      <section className="border border-slate-200 bg-white rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">2. Device Token, XASU & XSTS Exchange</h2>
            <p className="mt-1 text-xs text-slate-600 max-w-2xl">
              Signs requests with the session&apos;s ES256 Proof-of-Possession keypair against{' '}
              <span className="font-mono">device.auth.xboxlive.com</span>,{' '}
              <span className="font-mono">user.auth.xboxlive.com</span>, and{' '}
              <span className="font-mono">xsts.auth.xboxlive.com</span>.
            </p>
          </div>
          <button
            type="button"
            onClick={handleExchangeXsts}
            disabled={busy || !summary?.hasMsaToken}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-slate-900 bg-white border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
            Acquire XSTS Token
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-700">Relying Party</span>
            <select
              value={relyingParty}
              onChange={(e) => setRelyingParty(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-white border border-slate-300 rounded-md"
            >
              <option value="http://xboxlive.com">http://xboxlive.com (Title Hub + standard)</option>
              <option value="https://xboxlive.com">https://xboxlive.com</option>
              <option value="http://titlestorage.xboxlive.com">http://titlestorage.xboxlive.com</option>
            </select>
          </label>
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-700">Sandbox ID</span>
            <input
              type="text"
              value={sandboxId}
              onChange={(e) => setSandboxId(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-white border border-slate-300 rounded-md"
            />
          </label>
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-700">RPS Ticket Prefix</span>
            <select
              value={rpsPrefix}
              onChange={(e) => setRpsPrefix(e.target.value === 't=' ? 't=' : 'd=')}
              className="w-full px-3 py-2 text-xs font-mono bg-white border border-slate-300 rounded-md"
            >
              <option value="d=">d= (RPS / MSA ticket)</option>
              <option value="t=">t= (Compact OAuth ticket)</option>
            </select>
          </label>
        </div>

        {lastExchange && (
          <div className="border-t border-slate-100 pt-4 flex items-start gap-2.5 text-xs text-slate-700">
            <ShieldCheck className="w-4 h-4 text-emerald-700 mt-0.5 shrink-0" />
            <div className="font-mono space-y-0.5">
              <div>
                XUID: {lastExchange.xuid} · Gamertag: {lastExchange.gamertag || '—'} · UHS: {lastExchange.uhsPreview}
              </div>
              <div className="text-slate-500">
                Relying Party: {lastExchange.relyingParty} · Device Token: {lastExchange.usedDeviceToken ? 'Attached' : 'Not attached'} · Expires: {lastExchange.expiresAt || '—'}
              </div>
            </div>
          </div>
        )}
      </section>

      {statusMsg && (
        <div className="p-3 rounded-md border border-emerald-200 bg-emerald-50 text-xs text-emerald-900">
          {statusMsg}
        </div>
      )}
      {errorMsg && (
        <div className="p-3 rounded-md border border-red-200 bg-red-50 text-xs text-red-900">
          {errorMsg}
        </div>
      )}
    </div>
  );
}
