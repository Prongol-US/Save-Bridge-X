import React, { useRef, useState } from 'react';
import { Download, FileUp, RefreshCw } from 'lucide-react';
import { BackupEntry, downloadBackupBlob, SessionSummary } from '../lib/api';
import { inspectWgsFile, ParsedWgsIndex } from '../lib/wgsParser';

interface WgsInspectorViewProps {
  summary: SessionSummary | null;
  backups: BackupEntry[];
  onRefreshBackups: () => Promise<void>;
}

export function WgsInspectorView({ summary, backups, onRefreshBackups }: WgsInspectorViewProps) {
  const [parsed, setParsed] = useState<ParsedWgsIndex | null>(null);
  const [inspecting, setInspecting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  async function processFile(file: File) {
    setErrorMsg(null);
    setInspecting(true);
    try {
      const result = await inspectWgsFile(file);
      setParsed(result);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to inspect file.');
    } finally {
      setInspecting(false);
    }
  }

  function handleExportJson() {
    if (!parsed) return;
    const blob = new Blob([JSON.stringify(parsed, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${parsed.fileName}.analysis.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function handleDownloadBackup(entry: BackupEntry) {
    setErrorMsg(null);
    try {
      await downloadBackupBlob(entry);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Download failed.');
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
          Backup Vault & WGS Inspector
        </h1>
        <p className="mt-1 text-sm text-slate-600 max-w-3xl">
          Inspect local <span className="font-mono text-slate-800">containers.index</span> files,
          container manifests, or raw save blobs right in your browser (never uploaded), and download
          server-side SHA-256 backup snapshots created before cloud writes.
        </p>
      </div>

      {/* Dropzone */}
      <section
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          const f = e.dataTransfer.files?.[0];
          if (f) void processFile(f);
        }}
        className={`border border-dashed rounded-lg p-8 text-center transition-colors ${
          dragging ? 'border-emerald-600 bg-emerald-50/50' : 'border-slate-300 bg-white'
        }`}
      >
        <input
          ref={fileRef}
          type="file"
          className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) void processFile(f);
          }}
        />
        <FileUp className="w-6 h-6 text-slate-500 mx-auto" />
        <p className="mt-2 text-sm font-medium text-slate-900">
          Drop a <span className="font-mono">containers.index</span> or save blob file to inspect
        </p>
        <p className="mt-1 text-xs text-slate-500">
          Parsed locally with Web Crypto SHA-256, UTF-16LE string decoding, Windows FILETIME, and little-endian GUID checks.
        </p>
        <button
          type="button"
          onClick={() => fileRef.current?.click()}
          disabled={inspecting}
          className="mt-4 px-4 py-2 text-xs font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
        >
          {inspecting ? 'Analyzing...' : 'Choose File'}
        </button>
      </section>

      {errorMsg && (
        <div className="p-3 rounded-md border border-red-200 bg-red-50 text-xs text-red-900">
          {errorMsg}
        </div>
      )}

      {parsed && (
        <section className="border border-slate-200 bg-white rounded-lg p-5 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-100 pb-4">
            <div className="space-y-1 min-w-0">
              <h2 className="text-sm font-semibold text-slate-900 font-mono truncate">
                {parsed.fileName}
              </h2>
              <p className="text-xs text-slate-600 font-mono tabular-nums break-all">
                {parsed.totalBytes.toLocaleString()} bytes · SHA-256: {parsed.sha256}
              </p>
              <p className={`text-xs ${parsed.parsedOk ? 'text-emerald-700' : 'text-amber-700'}`}>
                {parsed.parsedOk
                  ? 'Strict check passed: 0 trailing bytes left after parsing index entries.'
                  : parsed.error || 'File is not a standard v0x0E containers.index — inspect hex view below.'}
              </p>
            </div>
            <button
              type="button"
              onClick={handleExportJson}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-800 bg-slate-100 border border-slate-200 rounded-md hover:bg-slate-200 whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              Export JSON
            </button>
          </div>

          {parsed.header && (
            <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
              <div>
                <dt className="text-slate-500">Index Version</dt>
                <dd className="font-mono tabular-nums text-slate-900 mt-0.5">
                  {parsed.header.version} (0x{parsed.header.version.toString(16).toUpperCase()})
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Containers</dt>
                <dd className="font-mono tabular-nums text-slate-900 mt-0.5">{parsed.header.containerCount}</dd>
              </div>
              <div>
                <dt className="text-slate-500">AUM ID</dt>
                <dd className="font-mono text-slate-900 mt-0.5 truncate">{parsed.header.aumId || '—'}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Header Timestamp</dt>
                <dd className="font-mono tabular-nums text-slate-900 mt-0.5">{parsed.header.timestampIso || '—'}</dd>
              </div>
            </dl>
          )}

          {parsed.entries.length > 0 && (
            <div className="overflow-x-auto border border-slate-200 rounded-md">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                  <tr>
                    <th className="py-2 px-3 font-medium">Name</th>
                    <th className="py-2 px-3 font-medium">Blob #</th>
                    <th className="py-2 px-3 font-medium">Folder GUID</th>
                    <th className="py-2 px-3 font-medium">Modified (UTC)</th>
                    <th className="py-2 px-3 font-medium text-right">Size (Bytes)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {parsed.entries.map((entry, idx) => (
                    <tr key={`${entry.folderGuid}-${idx}`}>
                      <td className="py-2 px-3 font-mono text-slate-900">{entry.name || entry.altName || '—'}</td>
                      <td className="py-2 px-3 font-mono tabular-nums text-slate-700">container.{entry.blobNumber}</td>
                      <td className="py-2 px-3 font-mono text-slate-700">{entry.folderGuid}</td>
                      <td className="py-2 px-3 font-mono tabular-nums text-slate-600">{entry.modifiedIso || '—'}</td>
                      <td className="py-2 px-3 font-mono tabular-nums text-right text-slate-900">
                        {BigInt(entry.sizeBytes).toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div>
            <h3 className="text-xs font-semibold text-slate-900 mb-2">Hex Preview (First 1024 Bytes)</h3>
            <pre className="text-xs font-mono bg-slate-950 text-slate-100 p-4 rounded-md overflow-x-auto leading-relaxed">
              {parsed.hexPreview}
            </pre>
          </div>
        </section>
      )}

      {/* Server-side pre-mutation Backup Vault */}
      <section className="border border-slate-200 bg-white rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">Pre-Mutation Cloud Backup Vault</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Automatic SHA-256 snapshots created on every GET download and before PUT/DELETE requests.
            </p>
          </div>
          <button
            type="button"
            onClick={onRefreshBackups}
            disabled={!summary?.sessionActive}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-800 bg-slate-100 border border-slate-200 rounded-md hover:bg-slate-200 whitespace-nowrap shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="py-2.5 px-4 font-medium">Created (UTC)</th>
                <th className="py-2.5 px-4 font-medium">Trigger</th>
                <th className="py-2.5 px-4 font-medium">SCID / Subpath</th>
                <th className="py-2.5 px-4 font-medium">SHA-256</th>
                <th className="py-2.5 px-4 font-medium text-right">Size</th>
                <th className="py-2.5 px-4 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {backups.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-10 px-4 text-center text-sm text-slate-500">
                    No cloud snapshots recorded yet. Run a GET/PUT/DELETE request in Connected Storage REST to generate verified backups.
                  </td>
                </tr>
              ) : (
                backups.map((b) => (
                  <tr key={b.id} className="hover:bg-slate-50">
                    <td className="py-2.5 px-4 font-mono tabular-nums text-slate-700 whitespace-nowrap">
                      {b.createdAt.replace('T', ' ').slice(0, 19)}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-900 whitespace-nowrap">{b.method}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-700 max-w-64 truncate">
                      {b.scid.slice(0, 8)}... / {b.subpath}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-600 whitespace-nowrap">
                      {b.sha256.slice(0, 14)}...
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-900 whitespace-nowrap">
                      {b.sizeBytes.toLocaleString()} B
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => void handleDownloadBackup(b)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-emerald-800 hover:bg-emerald-100 rounded whitespace-nowrap"
                      >
                        <Download className="w-3 h-3" />
                        Download
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
