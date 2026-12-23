import React, { useRef, useState } from 'react';
import { Lock, Unlock, KeyRound, Send, Upload, AlertTriangle, Copy, Check } from 'lucide-react';
import {
  acquireLock,
  previewSignature,
  releaseLock,
  sendStorageRequest,
  SessionSummary,
  SignatureBreakdown,
  StorageResult,
} from '../lib/api';

interface ConnectedStorageViewProps {
  summary: SessionSummary | null;
  xuid: string;
  scid: string;
  pfn: string;
  contractVersion: string;
  onChangeXuid: (val: string) => void;
  onChangeScid: (val: string) => void;
  onChangePfn: (val: string) => void;
  onChangeContractVersion: (val: string) => void;
  onSummaryUpdate: (summary: SessionSummary) => void;
  onJumpToAuth: () => void;
  onBackupCreated: () => void;
}

const PRESET_PATHS = [
  { label: 'Root', value: '' },
  { label: 'Lock', value: 'lock' },
  { label: 'Containers', value: 'containers' },
];

export function ConnectedStorageView({
  summary,
  xuid,
  scid,
  pfn,
  contractVersion,
  onChangeXuid,
  onChangeScid,
  onChangePfn,
  onChangeContractVersion,
  onSummaryUpdate,
  onJumpToAuth,
  onBackupCreated,
}: ConnectedStorageViewProps) {
  const [method, setMethod] = useState<'GET' | 'PUT' | 'DELETE'>('GET');
  const [subpath, setSubpath] = useState('');
  const [ifMatch, setIfMatch] = useState('');
  const [contentType, setContentType] = useState('application/octet-stream');
  const [payloadMode, setPayloadMode] = useState<'file' | 'text'>('text');
  const [textPayload, setTextPayload] = useState('');
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
  const [uploadedBase64, setUploadedBase64] = useState('');
  const [uploadedSize, setUploadedSize] = useState(0);

  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [sigPreview, setSigPreview] = useState<{
    targetUrl: string;
    pathAndQuery: string;
    signedWithActiveXsts: boolean;
    breakdown: SignatureBreakdown;
  } | null>(null);
  const [lastResult, setLastResult] = useState<StorageResult | null>(null);
  const [responseTab, setResponseTab] = useState<'body' | 'hex' | 'headers' | 'signature'>('body');
  const [copiedSig, setCopiedSig] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);

  const effectiveXuid = xuid || summary?.xuid || '';
  const activeLock = summary?.activeLocks.find(
    (l) => l.xuid === effectiveXuid && l.scid.toLowerCase() === scid.toLowerCase()
  );

  function getBodyBase64(): string {
    if (method !== 'PUT') return '';
    if (payloadMode === 'file') return uploadedBase64;
    if (!textPayload) return '';
    const bytes = new TextEncoder().encode(textPayload);
    let binary = '';
    for (let i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  function handleFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 16 * 1024 * 1024) {
      setErrorMsg('Upload file exceeds the 16 MB limit.');
      return;
    }
    setErrorMsg(null);
    const reader = new FileReader();
    reader.onload = () => {
      const dataUrl = String(reader.result || '');
      const base64 = dataUrl.includes(',') ? dataUrl.split(',')[1] : '';
      setUploadedBase64(base64);
      setUploadedFileName(file.name);
      setUploadedSize(file.size);
    };
    reader.readAsDataURL(file);
  }

  async function handleSignPreview() {
    setErrorMsg(null);
    setBusyAction('sign');
    try {
      const res = await previewSignature({
        method,
        xuid: effectiveXuid.trim(),
        scid: scid.trim(),
        subpath,
        bodyBase64: getBodyBase64(),
      });
      setSigPreview(res);
      setResponseTab('signature');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to generate signature preview.');
    } finally {
      setBusyAction(null);
    }
  }

  async function handleLock(action: 'acquire' | 'release') {
    setErrorMsg(null);
    setBusyAction(action);
    try {
      const params = {
        xuid: effectiveXuid.trim(),
        scid: scid.trim(),
        contractVersion: contractVersion.trim() || '107',
        pfn: pfn.trim(),
        ifMatch: ifMatch.trim() || activeLock?.etag || undefined,
      };
      const out = action === 'acquire' ? await acquireLock(params) : await releaseLock(params);
      setLastResult(out.result);
      onSummaryUpdate(out.summary);
      if (out.result.etag) {
        setIfMatch(out.result.etag);
      }
      setResponseTab('body');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : `Failed to ${action} lock.`);
    } finally {
      setBusyAction(null);
    }
  }

  async function handleSend() {
    setErrorMsg(null);
    setBusyAction('send');
    try {
      const out = await sendStorageRequest({
        method,
        xuid: effectiveXuid.trim(),
        scid: scid.trim(),
        subpath,
        contractVersion: contractVersion.trim() || '107',
        pfn: pfn.trim(),
        ifMatch: ifMatch.trim() || undefined,
        contentType,
        bodyBase64: getBodyBase64(),
      });
      setLastResult(out.result);
      onSummaryUpdate(out.summary);
      if (out.result.etag) {
        setIfMatch(out.result.etag);
      }
      if (out.result.backupCreated) {
        onBackupCreated();
      }
      setResponseTab('body');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Request failed.');
    } finally {
      setBusyAction(null);
    }
  }

  async function copyHeaderValue(val: string) {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedSig(true);
      setTimeout(() => setCopiedSig(false), 1500);
    } catch {
      // ignore clipboard errors
    }
  }

  const activeSignature = lastResult?.signatureBreakdown ?? sigPreview?.breakdown ?? null;
  const resolvedPathDisplay =
    `/connectedstorage/users/xuid(${effectiveXuid || '{xuid}'})/scids/${(scid || '{scid}').toLowerCase()}` +
    (subpath.trim().replace(/^\/+/, '') ? `/${subpath.trim().replace(/^\/+/, '')}` : '');

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Connected Storage REST Client
          </h1>
          <p className="mt-1 text-sm text-slate-600 max-w-3xl">
            Send signed HTTP requests directly to{' '}
            <span className="font-mono text-slate-800">titlestorage.xboxlive.com</span> with
            ECDSA P-256 Proof-of-Possession headers, explicit lock control, and automatic SHA-256
            snapshots before writes.
          </p>
        </div>
        {!summary?.hasXstsToken && (
          <button
            type="button"
            onClick={onJumpToAuth}
            className="px-4 py-2 text-sm font-medium text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-md hover:bg-emerald-100 transition-colors whitespace-nowrap shrink-0 self-start"
          >
            Sign in for live calls
          </button>
        )}
      </div>

      {/* Honest technical boundary notice */}
      <div className="border border-amber-200 bg-amber-50/70 rounded-lg p-4 flex items-start gap-3">
        <AlertTriangle className="w-4 h-4 text-amber-700 mt-0.5 shrink-0" />
        <div className="text-xs leading-relaxed text-amber-950">
          <span className="font-semibold">Experimental retail-title restriction:</span>{' '}
          Xbox does not provide a public third-party write API for arbitrary console-only saves.
          Consumer XSTS tokens commonly succeed on Title Hub and may be rejected with HTTP 403 on
          Connected Storage writes lacking title-scoped or sandbox claims. This client surfaces the
          exact live HTTP status, headers, and signature bytes without mocking responses.
        </div>
      </div>

      {/* Target parameters + Lock strip */}
      <section className="border border-slate-200 bg-white rounded-lg p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-100">
          <div className="min-w-0">
            <h2 className="text-sm font-semibold text-slate-900">Target Storage Scope</h2>
            <p className="mt-1 font-mono text-xs text-slate-500 break-all">
              https://titlestorage.xboxlive.com{resolvedPathDisplay}
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <span className="text-xs text-slate-500 mr-1 whitespace-nowrap">
              Lock: {activeLock ? `Held (${activeLock.etag ? `ETag ${activeLock.etag}` : 'no ETag'})` : 'Released'}
            </span>
            <button
              type="button"
              onClick={() => handleLock('acquire')}
              disabled={busyAction !== null || !summary?.hasXstsToken}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-800 bg-slate-100 border border-slate-200 rounded-md hover:bg-slate-200 disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0"
            >
              <Lock className="w-3.5 h-3.5" />
              {busyAction === 'acquire' ? 'Locking...' : 'Acquire Lock'}
            </button>
            <button
              type="button"
              onClick={() => handleLock('release')}
              disabled={busyAction !== null || !summary?.hasXstsToken}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-red-800 bg-red-50 border border-red-200 rounded-md hover:bg-red-100 disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0"
            >
              <Unlock className="w-3.5 h-3.5" />
              {busyAction === 'release' ? 'Releasing...' : 'Release Lock'}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-700">XUID</span>
            <input
              type="text"
              value={effectiveXuid}
              onChange={(e) => onChangeXuid(e.target.value)}
              placeholder="2533274790395904"
              className="w-full px-3 py-2 text-xs font-mono tabular-nums bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-emerald-600/30 focus:border-emerald-700"
            />
          </label>
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-700">SCID (GUID)</span>
            <input
              type="text"
              value={scid}
              onChange={(e) => onChangeScid(e.target.value)}
              placeholder="00000000-0000-0000-0000-000000000000"
              className="w-full px-3 py-2 text-xs font-mono tabular-nums bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-emerald-600/30 focus:border-emerald-700"
            />
          </label>
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-700">Package Family Name (x-xbl-pfn)</span>
            <input
              type="text"
              value={pfn}
              onChange={(e) => onChangePfn(e.target.value)}
              placeholder="Optional for console titles"
              className="w-full px-3 py-2 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-emerald-600/30 focus:border-emerald-700"
            />
          </label>
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-700">Contract Version</span>
            <input
              type="text"
              value={contractVersion}
              onChange={(e) => onChangeContractVersion(e.target.value)}
              placeholder="107"
              className="w-full px-3 py-2 text-xs font-mono tabular-nums bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-emerald-600/30 focus:border-emerald-700"
            />
          </label>
        </div>

        {/* Method + Subpath + Actions */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-end">
          <div className="lg:col-span-2 space-y-1.5">
            <span className="text-xs font-medium text-slate-700">Method</span>
            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
              {(['GET', 'PUT', 'DELETE'] as const).map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setMethod(m)}
                  className={`flex-1 py-1.5 text-xs font-mono font-medium rounded transition-colors whitespace-nowrap ${
                    method === m ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {m}
                </button>
              ))}
            </div>
          </div>

          <div className="lg:col-span-5 space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-700">Relative Subpath</span>
              <div className="flex items-center gap-2 text-xs text-slate-500">
                {PRESET_PATHS.map((preset) => (
                  <button
                    key={preset.label}
                    type="button"
                    onClick={() => setSubpath(preset.value)}
                    className="hover:text-emerald-700 underline-offset-2 hover:underline whitespace-nowrap"
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
            </div>
            <input
              type="text"
              value={subpath}
              onChange={(e) => setSubpath(e.target.value)}
              placeholder="e.g. containers or containers/SaveSlot1/atoms/..."
              className="w-full px-3 py-2 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-emerald-600/30 focus:border-emerald-700"
            />
          </div>

          <label className="lg:col-span-2 block space-y-1.5">
            <span className="text-xs font-medium text-slate-700">If-Match / ETag</span>
            <input
              type="text"
              value={ifMatch}
              onChange={(e) => setIfMatch(e.target.value)}
              placeholder="Optional"
              className="w-full px-3 py-2 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-emerald-600/30 focus:border-emerald-700"
            />
          </label>

          <div className="lg:col-span-3 flex items-center gap-2">
            <button
              type="button"
              onClick={handleSignPreview}
              disabled={busyAction !== null}
              className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-50 transition-colors whitespace-nowrap"
            >
              <KeyRound className="w-3.5 h-3.5" />
              {busyAction === 'sign' ? 'Signing...' : 'Sign Preview'}
            </button>
            <button
              type="button"
              onClick={handleSend}
              disabled={busyAction !== null || !summary?.hasXstsToken}
              className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium text-white bg-emerald-700 rounded-md hover:bg-emerald-800 disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap"
            >
              <Send className="w-3.5 h-3.5" />
              {busyAction === 'send' ? 'Sending...' : 'Send Request'}
            </button>
          </div>
        </div>

        {/* PUT payload section */}
        {method === 'PUT' && (
          <div className="pt-4 border-t border-slate-100 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
                <button
                  type="button"
                  onClick={() => setPayloadMode('text')}
                  className={`px-3 py-1 text-xs font-medium rounded whitespace-nowrap ${
                    payloadMode === 'text' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
                  }`}
                >
                  Text / JSON
                </button>
                <button
                  type="button"
                  onClick={() => setPayloadMode('file')}
                  className={`px-3 py-1 text-xs font-medium rounded whitespace-nowrap ${
                    payloadMode === 'file' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
                  }`}
                >
                  Binary Blob File
                </button>
              </div>
              <label className="flex items-center gap-2 text-xs text-slate-600">
                <span>Content-Type</span>
                <input
                  type="text"
                  value={contentType}
                  onChange={(e) => setContentType(e.target.value)}
                  className="px-2.5 py-1 font-mono text-xs border border-slate-300 rounded-md bg-white w-56"
                />
              </label>
            </div>

            {payloadMode === 'text' ? (
              <textarea
                rows={4}
                value={textPayload}
                onChange={(e) => setTextPayload(e.target.value)}
                placeholder="Raw request body for PUT (empty allowed for lock updates)."
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-emerald-600/30"
              />
            ) : (
              <div className="flex flex-wrap items-center gap-3 p-4 border border-dashed border-slate-300 rounded-md bg-slate-50">
                <input
                  ref={fileInputRef}
                  type="file"
                  className="hidden"
                  onChange={handleFileChange}
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="inline-flex items-center gap-2 px-3 py-1.5 text-xs font-medium text-slate-800 bg-white border border-slate-300 rounded-md hover:bg-slate-100 whitespace-nowrap"
                >
                  <Upload className="w-3.5 h-3.5" />
                  Select Save Blob
                </button>
                <span className="text-xs text-slate-600 font-mono tabular-nums">
                  {uploadedFileName
                    ? `${uploadedFileName} · ${uploadedSize.toLocaleString()} bytes`
                    : 'No file selected (max 16 MB). Existing cloud path is backed up automatically before PUT.'}
                </span>
              </div>
            )}
          </div>
        )}

        {errorMsg && (
          <div className="p-3 rounded-md border border-red-200 bg-red-50 text-xs text-red-900">
            {errorMsg}
          </div>
        )}
      </section>

      {/* Response & Signature Inspector */}
      <section className="border border-slate-200 bg-white rounded-lg overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-3 border-b border-slate-200 bg-slate-50/70">
          <div className="flex items-center gap-1">
            {(
              [
                ['body', 'Response Body'],
                ['hex', 'Hex Dump'],
                ['headers', 'Headers'],
                ['signature', 'PoP Signature'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setResponseTab(id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  responseTab === id
                    ? 'bg-white text-slate-900 border border-slate-200 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {lastResult ? (
            <div className="flex items-center gap-2 text-xs font-mono tabular-nums text-slate-600">
              <span className={lastResult.ok ? 'text-emerald-700 font-semibold' : 'text-red-700 font-semibold'}>
                HTTP {lastResult.status} {lastResult.statusText}
              </span>
              <span aria-hidden="true">·</span>
              <span>{lastResult.durationMs} ms</span>
              <span aria-hidden="true">·</span>
              <span>{lastResult.bodyBytesLength.toLocaleString()} B</span>
            </div>
          ) : (
            <div className="text-xs text-slate-500">
              {sigPreview ? 'Signature preview computed locally on server' : 'No request sent yet'}
            </div>
          )}
        </div>

        <div className="p-5">
          {lastResult && responseTab !== 'signature' && (
            <div className="mb-4 pb-3 border-b border-slate-100 text-xs text-slate-700 space-y-1">
              <p>{lastResult.diagnosis}</p>
              <p className="font-mono text-slate-500 break-all">
                SHA-256: {lastResult.bodySha256}
                {lastResult.etag ? ` · ETag: ${lastResult.etag}` : ''}
                {lastResult.backupCreated ? ` · Snapshot saved (${lastResult.backupCreated.id.slice(0, 8)})` : ''}
              </p>
            </div>
          )}

          {responseTab === 'body' && (
            lastResult ? (
              <pre className="text-xs font-mono bg-slate-950 text-slate-100 p-4 rounded-md overflow-x-auto max-h-96 leading-relaxed">
                {lastResult.bodyTextPreview || '(Empty response body)'}
              </pre>
            ) : (
              <p className="text-sm text-slate-500 py-8 text-center">
                Click <span className="font-medium text-slate-800">Sign Preview</span> to inspect a live ECDSA P-256
                Xbox Signature header immediately, or sign in via Microsoft Device Code to execute live calls.
              </p>
            )
          )}

          {responseTab === 'hex' && (
            lastResult ? (
              <pre className="text-xs font-mono bg-slate-950 text-slate-100 p-4 rounded-md overflow-x-auto max-h-96 leading-relaxed">
                {lastResult.bodyHexPreview || '(Empty response body)'}
              </pre>
            ) : (
              <p className="text-sm text-slate-500 py-8 text-center">No response bytes captured yet.</p>
            )
          )}

          {responseTab === 'headers' && (
            lastResult ? (
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs">
                <div>
                  <h3 className="font-semibold text-slate-900 mb-2">Request Headers Sent</h3>
                  <dl className="divide-y divide-slate-100 border border-slate-200 rounded-md">
                    {Object.entries(lastResult.requestHeaders).map(([k, v]) => (
                      <div key={k} className="grid grid-cols-3 gap-3 px-3 py-2">
                        <dt className="font-mono text-slate-600 truncate">{k}</dt>
                        <dd className="col-span-2 font-mono text-slate-900 break-all">{v}</dd>
                      </div>
                    ))}
                  </dl>
                </div>
                <div>
                  <h3 className="font-semibold text-slate-900 mb-2">Response Headers Received</h3>
                  <dl className="divide-y divide-slate-100 border border-slate-200 rounded-md">
                    {Object.entries(lastResult.responseHeaders).map(([k, v]) => (
                      <div key={k} className="grid grid-cols-3 gap-3 px-3 py-2">
                        <dt className="font-mono text-slate-600 truncate">{k}</dt>
                        <dd className="col-span-2 font-mono text-slate-900 break-all">{v}</dd>
                      </div>
                    ))}
                  </dl>
                </div>
              </div>
            ) : (
              <p className="text-sm text-slate-500 py-8 text-center">Send a request to inspect HTTP headers.</p>
            )
          )}

          {responseTab === 'signature' && (
            activeSignature ? (
              <div className="space-y-4">
                <div className="flex items-start justify-between gap-4">
                  <div className="min-w-0">
                    <h3 className="text-sm font-semibold text-slate-900">ECDSA P-256 Signature Header</h3>
                    <p className="text-xs text-slate-600 mt-0.5">
                      Policy (4 B) + FILETIME (8 B BE) + IEEE P1363 raw R||S (64 B), Base64-encoded.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => copyHeaderValue(activeSignature.headerValue)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-800 bg-slate-100 border border-slate-200 rounded-md hover:bg-slate-200 whitespace-nowrap shrink-0"
                  >
                    {copiedSig ? <Check className="w-3.5 h-3.5 text-emerald-700" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedSig ? 'Copied' : 'Copy Header'}
                  </button>
                </div>

                <div className="font-mono text-xs bg-slate-950 text-emerald-300 p-3 rounded-md break-all">
                  {activeSignature.headerValue}
                </div>

                <dl className="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-2 text-xs border-t border-slate-100 pt-4">
                  <div className="flex justify-between gap-4 py-1 border-b border-slate-100">
                    <dt className="text-slate-500">Device ID</dt>
                    <dd className="font-mono text-slate-900 truncate">{activeSignature.deviceId}</dd>
                  </div>
                  <div className="flex justify-between gap-4 py-1 border-b border-slate-100">
                    <dt className="text-slate-500">Policy / Method</dt>
                    <dd className="font-mono text-slate-900">0x{activeSignature.policyHex} · {activeSignature.method}</dd>
                  </div>
                  <div className="flex justify-between gap-4 py-1 border-b border-slate-100">
                    <dt className="text-slate-500">Windows FILETIME</dt>
                    <dd className="font-mono tabular-nums text-slate-900">{activeSignature.filetime}</dd>
                  </div>
                  <div className="flex justify-between gap-4 py-1 border-b border-slate-100">
                    <dt className="text-slate-500">Signed Payload Size</dt>
                    <dd className="font-mono tabular-nums text-slate-900">{activeSignature.payloadByteLength} bytes</dd>
                  </div>
                  <div className="flex justify-between gap-4 py-1 border-b border-slate-100 md:col-span-2">
                    <dt className="text-slate-500 shrink-0">Path & Query</dt>
                    <dd className="font-mono text-slate-900 break-all text-right">{activeSignature.pathAndQuery}</dd>
                  </div>
                  <div className="flex justify-between gap-4 py-1 border-b border-slate-100 md:col-span-2">
                    <dt className="text-slate-500 shrink-0">Body SHA-256</dt>
                    <dd className="font-mono text-slate-900 break-all text-right">{activeSignature.bodySha256}</dd>
                  </div>
                  <div className="flex justify-between gap-4 py-1 border-b border-slate-100 md:col-span-2">
                    <dt className="text-slate-500 shrink-0">JWK Public X / Y</dt>
                    <dd className="font-mono text-slate-900 break-all text-right">
                      {activeSignature.publicKeyX.slice(0, 18)}... / {activeSignature.publicKeyY.slice(0, 18)}...
                    </dd>
                  </div>
                </dl>
              </div>
            ) : (
              <p className="text-sm text-slate-500 py-8 text-center">
                Click <span className="font-medium text-slate-800">Sign Preview</span> to generate a real ECDSA P-256
                Xbox Signature header for the current path and payload.
              </p>
            )
          )}
        </div>
      </section>
    </div>
  );
}
