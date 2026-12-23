import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  Download,
  DownloadCloud,
  KeyRound,
  PackageOpen,
  RefreshCw,
  ShieldAlert,
  Trash2,
  Upload,
  UploadCloud,
} from 'lucide-react';
import {
  autoPullBatch,
  autoPullSaves,
  autoPushSave,
  AutoPullReport,
  AutoPushReport,
  BackupEntry,
  BatchPullResult,
  CipherMode,
  clearSaveKey,
  downloadBackupBlob,
  downloadBackupBundleZip,
  fetchSaveKeyFromGitHub,
  fetchSaveKeyStatus,
  fetchTitles,
  importSaveKey,
  repackSavePayload,
  SaveKeyStatus,
  SessionSummary,
  TitleRecord,
  unpackSavePayload,
  UnpackResult,
} from '../lib/api';

interface AutoPullViewProps {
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

const STAGE_LABEL: Record<string, string> = {
  list_containers: 'List Containers',
  atom_map: 'Atom Map',
  download_atom: 'Save Atom',
};

const PUSH_STEP_LABEL: Record<string, string> = {
  pre_backup: 'Pre-Push Backup',
  acquire_lock: 'Acquire /lock',
  upload_put: 'Upload PUT',
  release_lock: 'Release /lock',
};

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function statusTextClass(status: number): string {
  if (status >= 200 && status < 300) return 'text-[#b6f746]';
  if (status === 403 || status === 401 || status >= 500) return 'text-red-300';
  return 'text-amber-300';
}

export function AutoPullView({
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
}: AutoPullViewProps) {
  const [mode, setMode] = useState<'single' | 'batch' | 'push'>('single');
  const [titles, setTitles] = useState<TitleRecord[]>([]);
  const [selectedScids, setSelectedScids] = useState<Record<string, boolean>>({});
  const [loadingTitles, setLoadingTitles] = useState(false);

  // Pull state
  const [pulling, setPulling] = useState(false);
  const [bundling, setBundling] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [singleReport, setSingleReport] = useState<AutoPullReport | null>(null);
  const [batchResults, setBatchResults] = useState<BatchPullResult[] | null>(null);

  // Key manager state
  const [keyStatus, setKeyStatus] = useState<SaveKeyStatus | null>(null);
  const [keyTab, setKeyTab] = useState<'github' | 'manual'>('github');
  const [keyUrl, setKeyUrl] = useState('');
  const [keyLabel, setKeyLabel] = useState('');
  const [keyMaterial, setKeyMaterial] = useState('');
  const [keyBusy, setKeyBusy] = useState(false);

  // Unpack / Repack / Push state
  const [pushSubpath, setPushSubpath] = useState('');
  const [pushIfMatch, setPushIfMatch] = useState('');
  const [decryptMode, setDecryptMode] = useState<CipherMode>('none');
  const [encryptMode, setEncryptMode] = useState<CipherMode>('none');
  const [compressGzip, setCompressGzip] = useState(false);
  const [ivHex, setIvHex] = useState('');
  const [unpackInfo, setUnpackInfo] = useState<UnpackResult | null>(null);
  const [editorMode, setEditorMode] = useState<'text' | 'file'>('text');
  const [editorText, setEditorText] = useState('');
  const [uploadFileName, setUploadFileName] = useState<string | null>(null);
  const [uploadFileBase64, setUploadFileBase64] = useState('');
  const [confirmWrite, setConfirmWrite] = useState(false);
  const [packingBusy, setPackingBusy] = useState(false);
  const [pushing, setPushing] = useState(false);
  const [pushReport, setPushReport] = useState<AutoPushReport | null>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);

  const effectiveXuid = xuid || summary?.xuid || '';
  const authenticated = Boolean(summary?.hasXstsToken);

  useEffect(() => {
    void (async () => {
      try {
        const ks = await fetchSaveKeyStatus();
        setKeyStatus(ks);
      } catch {
        // ignore if session not ready yet
      }
    })();
  }, []);

  const pullableTitles = useMemo(() => titles.filter((t) => Boolean(t.scid)), [titles]);

  const allCollectedBackups = useMemo<BackupEntry[]>(() => {
    if (mode === 'batch') {
      const list: BackupEntry[] = [];
      for (const res of batchResults ?? []) {
        if (res.report?.backups) list.push(...res.report.backups);
      }
      return list;
    }
    return singleReport?.backups ?? [];
  }, [mode, singleReport, batchResults]);

  const backupById = useMemo(() => {
    const map = new Map<string, BackupEntry>();
    for (const b of allCollectedBackups) {
      map.set(b.id, b);
    }
    return map;
  }, [allCollectedBackups]);

  const selectedBatchTargets = useMemo(
    () =>
      pullableTitles
        .filter((t) => t.scid && selectedScids[t.scid.toLowerCase()])
        .map((t) => ({ name: t.name, scid: t.scid!, pfn: t.pfn ?? '' })),
    [pullableTitles, selectedScids]
  );

  async function handleLoadTitles() {
    setErrorMsg(null);
    setLoadingTitles(true);
    try {
      const list = await fetchTitles();
      setTitles(list);
      const defaults: Record<string, boolean> = {};
      list
        .filter((t) => Boolean(t.scid))
        .slice(0, 5)
        .forEach((t) => {
          defaults[t.scid!.toLowerCase()] = true;
        });
      setSelectedScids(defaults);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to fetch Title Hub history.');
    } finally {
      setLoadingTitles(false);
    }
  }

  function toggleTitle(titleScid: string) {
    const key = titleScid.toLowerCase();
    setSelectedScids((prev) => ({ ...prev, [key]: !prev[key] }));
  }

  async function handleFetchKey() {
    setErrorMsg(null);
    setStatusMsg(null);
    setKeyBusy(true);
    try {
      const next = await fetchSaveKeyFromGitHub({
        url: keyUrl.trim(),
        label: keyLabel.trim() || undefined,
      });
      setKeyStatus(next);
      setKeyUrl('');
      setStatusMsg(`Fetched ${next.bits}-bit save key (${next.fingerprint}) from ${next.sourceHost} into memory.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to fetch key from GitHub.');
    } finally {
      setKeyBusy(false);
    }
  }

  async function handleImportKey() {
    setErrorMsg(null);
    setStatusMsg(null);
    setKeyBusy(true);
    try {
      const next = await importSaveKey({
        label: keyLabel.trim() || 'custom-key',
        keyMaterial: keyMaterial.trim(),
      });
      setKeyStatus(next);
      setKeyMaterial('');
      setStatusMsg(`Loaded ${next.bits}-bit save key (${next.fingerprint}) into memory.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load save key.');
    } finally {
      setKeyBusy(false);
    }
  }

  async function handleClearKey() {
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const next = await clearSaveKey();
      setKeyStatus(next);
      setDecryptMode('none');
      setEncryptMode('none');
      setStatusMsg('Cleared save key from server memory.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to clear save key.');
    }
  }

  async function handleAutoPull() {
    setErrorMsg(null);
    setStatusMsg(null);
    setPulling(true);
    try {
      if (mode === 'single') {
        setSingleReport(null);
        const out = await autoPullSaves({
          xuid: effectiveXuid.trim(),
          scid: scid.trim(),
          pfn: pfn.trim(),
          contractVersion: contractVersion.trim() || '107',
        });
        setSingleReport(out.report);
        onSummaryUpdate(out.summary);
        if (out.report.backups.length > 0) {
          onBackupCreated();
        }
      } else {
        setBatchResults(null);
        const out = await autoPullBatch({
          xuid: effectiveXuid.trim(),
          contractVersion: contractVersion.trim() || '107',
          targets: selectedBatchTargets.length > 0 ? selectedBatchTargets : undefined,
          maxTitles: 10,
        });
        setBatchResults(out.results);
        onSummaryUpdate(out.summary);
        if (out.totalFiles > 0) {
          onBackupCreated();
        }
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Auto-pull failed.');
    } finally {
      setPulling(false);
    }
  }

  async function handleDownloadBundle() {
    if (allCollectedBackups.length === 0) return;
    setErrorMsg(null);
    setBundling(true);
    try {
      const label =
        mode === 'batch' ? 'xbox-saves-batch' : `xbox-saves-${scid.trim().slice(0, 8)}`;
      await downloadBackupBundleZip(
        allCollectedBackups.map((b) => b.id),
        label
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to download ZIP bundle.');
    } finally {
      setBundling(false);
    }
  }

  async function handleDownloadSingle(backupId: string) {
    const entry = backupById.get(backupId);
    if (!entry) return;
    setErrorMsg(null);
    try {
      await downloadBackupBlob(entry);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Download failed.');
    }
  }

  async function handleUnpackBackup(backupId: string) {
    setErrorMsg(null);
    setStatusMsg(null);
    setPackingBusy(true);
    try {
      const unpacked = await unpackSavePayload({
        backupId,
        decryptMode,
        ivHex: ivHex.trim() || undefined,
      });
      setUnpackInfo(unpacked);
      setPushSubpath(unpacked.subpath);
      setCompressGzip(unpacked.wasDecompressed);
      if (unpacked.isEditableText) {
        setEditorMode('text');
        setEditorText(unpacked.textPreview);
      } else {
        setEditorMode('file');
        setUploadFileBase64(unpacked.dataBase64);
        setUploadFileName(unpacked.subpath ? `${unpacked.subpath.split('/').pop()}.unpacked` : 'save.bin');
      }
      setMode('push');
      setStatusMsg(
        `Unpacked ${unpacked.sizeBytes.toLocaleString()} bytes (${unpacked.detectedFormat.toUpperCase()}). ` +
          (unpacked.notes.join(' ') || 'Ready to edit and push back.')
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to unpack save file.');
    } finally {
      setPackingBusy(false);
    }
  }

  function handleFilePick(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 16 * 1024 * 1024) {
      setErrorMsg('Selected file exceeds the 16 MB upload limit.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const url = String(reader.result || '');
      const b64 = url.includes(',') ? url.split(',')[1] : '';
      setUploadFileBase64(b64);
      setUploadFileName(file.name);
      setEditorMode('file');
      setErrorMsg(null);
    };
    reader.readAsDataURL(file);
  }

  async function handleTestRepack() {
    setErrorMsg(null);
    setStatusMsg(null);
    setPackingBusy(true);
    try {
      const res = await repackSavePayload({
        textPayload: editorMode === 'text' ? editorText : undefined,
        dataBase64: editorMode === 'file' ? uploadFileBase64 : undefined,
        compressGzip,
        encryptMode,
        ivHex: ivHex.trim() || undefined,
      });
      setStatusMsg(
        `Repack verified: ${res.sizeBytes.toLocaleString()} bytes · SHA-256 ${res.sha256.slice(0, 12)}... ` +
          (res.notes.join(' ') || '(raw payload)')
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Repack test failed.');
    } finally {
      setPackingBusy(false);
    }
  }

  async function handlePushSave() {
    setErrorMsg(null);
    setStatusMsg(null);
    setPushReport(null);
    setPushing(true);
    try {
      const res = await autoPushSave({
        xuid: effectiveXuid.trim(),
        scid: scid.trim(),
        subpath: pushSubpath.trim(),
        pfn: pfn.trim(),
        contractVersion: contractVersion.trim() || '107',
        ifMatch: pushIfMatch.trim() || undefined,
        textPayload: editorMode === 'text' ? editorText : undefined,
        dataBase64: editorMode === 'file' ? uploadFileBase64 : undefined,
        compressGzip,
        encryptMode,
        ivHex: ivHex.trim() || undefined,
        confirmWrite,
      });
      setPushReport(res.report);
      onSummaryUpdate(res.summary);
      if (res.report.preBackupId) {
        onBackupCreated();
      }
      if (res.report.etag) {
        setPushIfMatch(res.report.etag);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Auto-push failed.');
    } finally {
      setPushing(false);
    }
  }

  const totalBytesDownloaded = allCollectedBackups.reduce((sum, b) => sum + b.sizeBytes, 0);
  const stepDoneAuth = authenticated;
  const stepDonePull = Boolean(singleReport || batchResults);
  const stepDoneUnpack = Boolean(unpackInfo || editorText || uploadFileBase64);
  const stepDonePush = Boolean(pushReport?.ok);

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[#f4fced] text-balance">
            Auto-Sync Saves (Pull, Unpack &amp; Push)
          </h1>
          <p className="mt-1 text-sm text-[#9eb58c] max-w-3xl">
            Pull Xbox Connected Storage containers, automatically unpack GZIP or encrypted save blobs
            (using optional GitHub-fetched or manual keys), edit or replace payloads, and push back
            safely with automatic pre-push backups and lock cleanup.
          </p>
        </div>
        {!authenticated && (
          <button
            type="button"
            onClick={onJumpToAuth}
            className="xbox-btn-glass px-4 py-2 text-xs font-medium rounded-md whitespace-nowrap shrink-0 self-start"
          >
            Sign In First
          </button>
        )}
      </div>

      {/* Pipeline Steps Strip */}
      <section className="xbox-glass-subtle rounded-xl p-4">
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          {[
            { num: '1', label: 'Sign In', detail: authenticated ? summary?.gamertag || 'XSTS active' : 'Xbox / Device Code', done: stepDoneAuth },
            { num: '2', label: 'Pull Containers', detail: stepDonePull ? `${allCollectedBackups.length} file(s)` : 'GET + SHA-256', done: stepDonePull },
            { num: '3', label: 'Unpack & Edit', detail: stepDoneUnpack ? (keyStatus?.loaded ? `${keyStatus.bits}-bit key ready` : 'Plain / GZIP') : 'Optional key fetch', done: stepDoneUnpack },
            { num: '4', label: 'Pack & Push', detail: stepDonePush ? 'Uploaded & unlocked' : 'Backup → Lock → PUT', done: stepDonePush },
          ].map((step) => (
            <div
              key={step.num}
              className="flex items-center gap-2.5 px-3 py-2 rounded-lg border border-lime-400/12 bg-[#050803]/60"
            >
              {step.done ? (
                <CheckCircle2 className="w-4 h-4 text-[#b6f746] shrink-0" />
              ) : (
                <span className="w-4 h-4 rounded-full border border-lime-400/35 text-[10px] font-mono text-[#a6c292] inline-flex items-center justify-center shrink-0">
                  {step.num}
                </span>
              )}
              <div className="min-w-0">
                <div className="font-medium text-[#edf5e6] truncate">{step.label}</div>
                <div className="text-[11px] text-[#8eaa78] font-mono truncate tabular-nums">
                  {step.detail}
                </div>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Optional Save Key Manager (Automatic GitHub fetch or manual load) */}
      <section className="xbox-glass rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <h2 className="text-sm font-semibold text-[#f1fae7] inline-flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-[#b6f746]" />
              Save Format Key (Optional Auto-Fetch)
            </h2>
            <p className="text-xs text-[#9cb48a]">
              Fetch a public key file from GitHub (<span className="font-mono text-[#c9f77e]">raw.githubusercontent.com</span>) or paste a 128/192/256-bit hex/Base64 key strictly in server memory for AES unpack/repack.
            </p>
          </div>
          {keyStatus?.loaded ? (
            <div className="flex items-center gap-3 shrink-0">
              <span className="text-xs font-mono text-[#b6f746]">
                {keyStatus.label} · {keyStatus.bits}-bit · {keyStatus.fingerprint}
              </span>
              <button
                type="button"
                onClick={handleClearKey}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-red-200 bg-red-950/45 border border-red-400/30 rounded-md hover:bg-red-900/55"
              >
                <Trash2 className="w-3 h-3" />
                Clear
              </button>
            </div>
          ) : (
            <div className="flex items-center gap-1 p-1 bg-[#060a04] border border-lime-400/16 rounded-md">
              <button
                type="button"
                onClick={() => setKeyTab('github')}
                className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap ${
                  keyTab === 'github' ? 'bg-lime-400/20 text-[#dcffa0]' : 'text-[#8eaa78]'
                }`}
              >
                Fetch from GitHub
              </button>
              <button
                type="button"
                onClick={() => setKeyTab('manual')}
                className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap ${
                  keyTab === 'manual' ? 'bg-lime-400/20 text-[#dcffa0]' : 'text-[#8eaa78]'
                }`}
              >
                Paste Key
              </button>
            </div>
          )}
        </div>

        {!keyStatus?.loaded && (
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
            {keyTab === 'github' ? (
              <>
                <label className="md:col-span-7 block space-y-1">
                  <span className="text-xs text-[#b5cca2]">GitHub Raw Key URL (HTTPS)</span>
                  <input
                    type="url"
                    value={keyUrl}
                    onChange={(e) => setKeyUrl(e.target.value)}
                    placeholder="https://raw.githubusercontent.com/org/repo/main/key.json"
                    className="xbox-input w-full px-3 py-2 text-xs font-mono rounded-md"
                  />
                </label>
                <label className="md:col-span-3 block space-y-1">
                  <span className="text-xs text-[#b5cca2]">Label (optional)</span>
                  <input
                    type="text"
                    value={keyLabel}
                    onChange={(e) => setKeyLabel(e.target.value)}
                    placeholder="game-format-key"
                    className="xbox-input w-full px-3 py-2 text-xs rounded-md"
                  />
                </label>
                <div className="md:col-span-2">
                  <button
                    type="button"
                    onClick={handleFetchKey}
                    disabled={keyBusy || !keyUrl.trim()}
                    className="xbox-btn-glass w-full px-3 py-2 text-xs font-medium rounded-md whitespace-nowrap"
                  >
                    {keyBusy ? 'Fetching...' : 'Fetch Key'}
                  </button>
                </div>
              </>
            ) : (
              <>
                <label className="md:col-span-7 block space-y-1">
                  <span className="text-xs text-[#b5cca2]">Hex or Base64 Key (masked)</span>
                  <input
                    type="password"
                    value={keyMaterial}
                    onChange={(e) => setKeyMaterial(e.target.value)}
                    placeholder="64 hex chars or Base64 (AES-256)"
                    autoComplete="off"
                    className="xbox-input w-full px-3 py-2 text-xs font-mono rounded-md"
                  />
                </label>
                <label className="md:col-span-3 block space-y-1">
                  <span className="text-xs text-[#b5cca2]">Label (optional)</span>
                  <input
                    type="text"
                    value={keyLabel}
                    onChange={(e) => setKeyLabel(e.target.value)}
                    placeholder="custom-key"
                    className="xbox-input w-full px-3 py-2 text-xs rounded-md"
                  />
                </label>
                <div className="md:col-span-2">
                  <button
                    type="button"
                    onClick={handleImportKey}
                    disabled={keyBusy || !keyMaterial.trim()}
                    className="xbox-btn-glass w-full px-3 py-2 text-xs font-medium rounded-md whitespace-nowrap"
                  >
                    {keyBusy ? 'Loading...' : 'Load Key'}
                  </button>
                </div>
              </>
            )}
          </div>
        )}
      </section>

      {/* Main Controls Card */}
      <section className="xbox-glass rounded-xl p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-lime-400/12">
          <div className="flex items-center gap-1 p-1 bg-[#060a04] border border-lime-400/16 rounded-md">
            {(
              [
                ['single', 'Pull (Download)'],
                ['batch', 'Batch Pull'],
                ['push', 'Pack & Push Back'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setMode(id)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  mode === id
                    ? 'bg-lime-400/20 text-[#dcffa0] border border-lime-300/35'
                    : 'text-[#8eaa78] hover:text-[#e6f5d8]'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {mode !== 'push' && (
            <div className="flex items-center gap-2">
              {allCollectedBackups.length > 0 && (
                <button
                  type="button"
                  onClick={handleDownloadBundle}
                  disabled={bundling}
                  className="xbox-btn-glass inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md whitespace-nowrap"
                >
                  <Archive className="w-3.5 h-3.5" />
                  {bundling
                    ? 'Packing ZIP...'
                    : `Download Bundle (.zip) · ${allCollectedBackups.length}`}
                </button>
              )}
              <button
                type="button"
                onClick={handleAutoPull}
                disabled={pulling || !authenticated}
                className="xbox-btn-primary inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-md whitespace-nowrap"
              >
                <DownloadCloud className={`w-3.5 h-3.5 ${pulling ? 'animate-pulse' : ''}`} />
                {pulling
                  ? 'Pulling...'
                  : mode === 'single'
                    ? 'Auto-Pull Saves'
                    : `Pull ${selectedBatchTargets.length > 0 ? selectedBatchTargets.length : 'Recent'} Title(s)`}
              </button>
            </div>
          )}
        </div>

        {/* Shared Target Fields */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-[#b5cca2]">XUID</span>
            <input
              type="text"
              value={effectiveXuid}
              onChange={(e) => onChangeXuid(e.target.value)}
              placeholder="2533274790395904"
              className="xbox-input w-full px-3 py-2 text-xs font-mono tabular-nums rounded-md"
            />
          </label>
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-[#b5cca2]">SCID (GUID)</span>
            <input
              type="text"
              value={scid}
              onChange={(e) => onChangeScid(e.target.value)}
              placeholder="00000000-0000-0000-0000-000000000000"
              className="xbox-input w-full px-3 py-2 text-xs font-mono tabular-nums rounded-md"
            />
          </label>
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-[#b5cca2]">Package Family Name (optional)</span>
            <input
              type="text"
              value={pfn}
              onChange={(e) => onChangePfn(e.target.value)}
              placeholder="Optional x-xbl-pfn"
              className="xbox-input w-full px-3 py-2 text-xs font-mono rounded-md"
            />
          </label>
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-[#b5cca2]">Contract Version</span>
            <input
              type="text"
              value={contractVersion}
              onChange={(e) => onChangeContractVersion(e.target.value)}
              placeholder="107"
              className="xbox-input w-full px-3 py-2 text-xs font-mono tabular-nums rounded-md"
            />
          </label>
        </div>

        {/* Batch Selector */}
        {mode === 'batch' && (
          <div className="space-y-4 pt-2 border-t border-lime-400/12">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="text-xs text-[#9eb58c]">
                Load your Xbox Live play history, pick which titles to pull (up to 10), and download them in one sweep.
              </p>
              <button
                type="button"
                onClick={handleLoadTitles}
                disabled={loadingTitles || !authenticated}
                className="xbox-btn-glass inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loadingTitles ? 'animate-spin' : ''}`} />
                {loadingTitles ? 'Loading...' : pullableTitles.length > 0 ? 'Refresh History' : 'Load Play History'}
              </button>
            </div>
            {pullableTitles.length > 0 && (
              <div className="max-h-56 overflow-y-auto border border-lime-400/15 rounded-lg divide-y divide-lime-400/10 bg-[#050803]/60">
                {pullableTitles.map((t) => {
                  const key = t.scid!.toLowerCase();
                  return (
                    <label
                      key={`${t.titleId}-${key}`}
                      className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-xs hover:bg-lime-400/6 cursor-pointer"
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <input
                          type="checkbox"
                          checked={Boolean(selectedScids[key])}
                          onChange={() => toggleTitle(t.scid!)}
                          className="accent-[#a3f024] w-3.5 h-3.5 shrink-0"
                        />
                        <span className="font-medium text-[#edf5e6] truncate">{t.name}</span>
                      </div>
                      <span className="font-mono text-[#8eaa78] whitespace-nowrap hidden sm:inline">
                        {t.scid}
                      </span>
                    </label>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* Pack & Push Back Editor */}
        {mode === 'push' && (
          <div className="space-y-4 pt-3 border-t border-lime-400/12">
            <div className="rounded-lg p-3.5 border border-amber-400/25 bg-amber-950/25 flex items-start gap-2.5 text-xs text-amber-100/90">
              <AlertTriangle className="w-4 h-4 text-amber-300 mt-0.5 shrink-0" />
              <span>
                Pushing overwrites the target cloud object. This pipeline always snapshots the current cloud file first,
                acquires <span className="font-mono">/lock</span>, sends <span className="font-mono">PUT</span>, and releases{' '}
                <span className="font-mono">/lock</span> in <span className="font-mono">finally</span>. Restricted retail titles may still return HTTP 403.
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <label className="md:col-span-2 block space-y-1">
                <span className="text-xs font-medium text-[#b5cca2]">Target Subpath (container/atom)</span>
                <input
                  type="text"
                  value={pushSubpath}
                  onChange={(e) => setPushSubpath(e.target.value)}
                  placeholder="e.g. SaveSlot1/atom-id"
                  className="xbox-input w-full px-3 py-2 text-xs font-mono rounded-md"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-xs font-medium text-[#b5cca2]">If-Match / ETag (optional)</span>
                <input
                  type="text"
                  value={pushIfMatch}
                  onChange={(e) => setPushIfMatch(e.target.value)}
                  placeholder="Auto-filled on pre-read"
                  className="xbox-input w-full px-3 py-2 text-xs font-mono rounded-md"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-xs font-medium text-[#b5cca2]">Repack Cipher</span>
                <select
                  value={encryptMode}
                  onChange={(e) => setEncryptMode(e.target.value as CipherMode)}
                  className="xbox-input w-full px-3 py-2 text-xs font-mono rounded-md"
                >
                  <option value="none">None (raw bytes)</option>
                  <option value="aes-gcm">AES-GCM (key required)</option>
                  <option value="aes-cbc">AES-CBC (key required)</option>
                </select>
              </label>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="flex items-center gap-1 p-1 bg-[#060a04] border border-lime-400/16 rounded-md">
                  <button
                    type="button"
                    onClick={() => setEditorMode('text')}
                    className={`px-3 py-1 text-xs font-medium rounded ${
                      editorMode === 'text' ? 'bg-lime-400/20 text-[#dcffa0]' : 'text-[#8eaa78]'
                    }`}
                  >
                    Text / JSON
                  </button>
                  <button
                    type="button"
                    onClick={() => setEditorMode('file')}
                    className={`px-3 py-1 text-xs font-medium rounded ${
                      editorMode === 'file' ? 'bg-lime-400/20 text-[#dcffa0]' : 'text-[#8eaa78]'
                    }`}
                  >
                    Binary File
                  </button>
                </div>
                <label className="inline-flex items-center gap-2 text-xs text-[#cbe0ba] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={compressGzip}
                    onChange={(e) => setCompressGzip(e.target.checked)}
                    className="accent-[#a3f024]"
                  />
                  GZIP Compress on Repack
                </label>
              </div>
              <label className="flex items-center gap-2 text-xs text-[#9eb58c]">
                <span>Custom IV (hex)</span>
                <input
                  type="text"
                  value={ivHex}
                  onChange={(e) => setIvHex(e.target.value)}
                  placeholder="Optional random IV"
                  className="xbox-input px-2.5 py-1 text-xs font-mono rounded-md w-44"
                />
              </label>
            </div>

            {editorMode === 'text' ? (
              <textarea
                rows={7}
                value={editorText}
                onChange={(e) => setEditorText(e.target.value)}
                placeholder="Click 'Unpack' on a pulled save file above, or paste your modified JSON/text payload here."
                className="xbox-input w-full px-3 py-2 text-xs font-mono rounded-md"
              />
            ) : (
              <div className="flex flex-wrap items-center gap-3 p-4 border border-dashed border-lime-400/25 rounded-md bg-[#060a04]/70">
                <input ref={fileInputRef} type="file" className="hidden" onChange={handleFilePick} />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="xbox-btn-glass inline-flex items-center gap-2 px-3 py-1.5 text-xs font-medium rounded-md"
                >
                  <Upload className="w-3.5 h-3.5" />
                  Select Modified Blob
                </button>
                <span className="text-xs font-mono text-[#9eb58c]">
                  {uploadFileName || 'No binary file loaded (max 16 MB).'}
                </span>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-4 pt-2">
              <label className="inline-flex items-center gap-2 text-xs text-[#dceccc] cursor-pointer">
                <input
                  type="checkbox"
                  checked={confirmWrite}
                  onChange={(e) => setConfirmWrite(e.target.checked)}
                  className="accent-[#a3f024]"
                />
                Confirm: back up cloud object, acquire lock, upload, and release lock
              </label>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleTestRepack}
                  disabled={packingBusy || (editorMode === 'text' ? !editorText : !uploadFileBase64)}
                  className="xbox-btn-glass px-3.5 py-2 text-xs font-medium rounded-md whitespace-nowrap"
                >
                  {packingBusy ? 'Packing...' : 'Verify Repack'}
                </button>
                <button
                  type="button"
                  onClick={handlePushSave}
                  disabled={
                    pushing ||
                    !authenticated ||
                    !confirmWrite ||
                    !pushSubpath.trim() ||
                    (editorMode === 'text' ? !editorText : !uploadFileBase64)
                  }
                  className="xbox-btn-primary inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-md whitespace-nowrap"
                >
                  <UploadCloud className={`w-3.5 h-3.5 ${pushing ? 'animate-pulse' : ''}`} />
                  {pushing ? 'Pushing...' : 'Push Save to Xbox Cloud'}
                </button>
              </div>
            </div>
          </div>
        )}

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
      </section>

      {/* Push Pipeline Report */}
      {mode === 'push' && pushReport && (
        <section className="xbox-glass rounded-xl overflow-hidden">
          <div className="p-4 border-b border-lime-400/12 flex flex-wrap items-center justify-between gap-3 bg-[#060a04]/55">
            <div>
              <h2 className="text-sm font-semibold text-[#f1fae7]">Push Report</h2>
              <p className={`text-xs mt-0.5 ${pushReport.ok ? 'text-[#b6f746]' : 'text-red-300'}`}>
                {pushReport.summaryMessage}
              </p>
            </div>
            <div className="text-xs font-mono tabular-nums text-[#cbe0ba]">
              {formatBytes(pushReport.payloadBytes)} · Lock released: {pushReport.lockReleased ? 'Yes' : pushReport.lockAcquired ? 'Warning' : 'N/A'}
            </div>
          </div>
          <div className="divide-y divide-lime-400/10">
            {pushReport.steps.map((st, idx) => (
              <div key={`${st.step}-${idx}`} className="px-4 py-3 flex items-center justify-between gap-4 text-xs">
                <div className="flex items-center gap-3 min-w-0">
                  <span className={`font-semibold w-32 shrink-0 ${st.ok ? 'text-[#b6f746]' : 'text-red-300'}`}>
                    {PUSH_STEP_LABEL[st.step] ?? st.step}
                  </span>
                  <span className="text-[#cbe0ba] truncate">{st.detail}</span>
                </div>
                <span className={`font-mono tabular-nums shrink-0 ${st.status ? statusTextClass(st.status) : 'text-[#8eaa78]'}`}>
                  {st.status ?? '—'}
                </span>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Single Target Pull Results */}
      {mode === 'single' && singleReport && (
        <section className="xbox-glass rounded-xl overflow-hidden">
          <div className="p-4 border-b border-lime-400/12 flex flex-wrap items-center justify-between gap-3 bg-[#060a04]/55">
            <div className="space-y-0.5">
              <h2 className="text-sm font-semibold text-[#f1fae7]">Pull Report</h2>
              <p className="text-xs text-[#9eb58c]">{singleReport.summaryMessage}</p>
            </div>
            <div className="flex items-center gap-3 text-xs font-mono tabular-nums text-[#cbe0ba]">
              <span>Decrypt on Unpack:</span>
              <select
                value={decryptMode}
                onChange={(e) => setDecryptMode(e.target.value as CipherMode)}
                className="xbox-input px-2 py-1 text-xs font-mono rounded"
              >
                <option value="none">Auto (Plain/GZIP)</option>
                <option value="aes-gcm">AES-GCM</option>
                <option value="aes-cbc">AES-CBC</option>
              </select>
              <span aria-hidden="true">·</span>
              <span>{formatBytes(singleReport.totalBytes)}</span>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#060a04]/70 border-b border-lime-400/12 text-[#9eb58c]">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Stage</th>
                  <th className="py-2.5 px-4 font-medium">Path</th>
                  <th className="py-2.5 px-4 font-medium">HTTP</th>
                  <th className="py-2.5 px-4 font-medium">Size</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-lime-400/10">
                {singleReport.items.map((item, idx) => (
                  <tr key={`${item.stage}-${item.subpath}-${idx}`} className="hover:bg-lime-400/5">
                    <td className="py-2.5 px-4 text-[#dceccc] whitespace-nowrap">
                      {STAGE_LABEL[item.stage] ?? item.stage}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[#cbe0ba] max-w-60 truncate">
                      {item.subpath}
                    </td>
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <span className={`font-mono font-semibold tabular-nums ${statusTextClass(item.status)}`}>
                        {item.status}
                      </span>
                      <div className="text-[11px] text-[#8eaa78] max-w-xs truncate" title={item.diagnosis}>
                        {item.diagnosis}
                      </div>
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-[#cbe0ba] whitespace-nowrap">
                      {formatBytes(item.sizeBytes)}
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      {item.backupId ? (
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => handleUnpackBackup(item.backupId!)}
                            disabled={packingBusy}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-[#dcffa0] border border-lime-400/25 hover:bg-lime-400/18 rounded transition-colors"
                          >
                            <PackageOpen className="w-3 h-3" />
                            Unpack
                          </button>
                          <button
                            type="button"
                            onClick={() => handleDownloadSingle(item.backupId!)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-[#c9f77e] hover:text-[#060904] hover:bg-[#b6f746] rounded transition-colors"
                          >
                            <Download className="w-3 h-3" />
                            Download
                          </button>
                        </div>
                      ) : (
                        <span className="text-[#697d5a]">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Batch Pull Results */}
      {mode === 'batch' && batchResults && (
        <section className="xbox-glass rounded-xl overflow-hidden">
          <div className="p-4 border-b border-lime-400/12 flex flex-wrap items-center justify-between gap-3 bg-[#060a04]/55">
            <h2 className="text-sm font-semibold text-[#f1fae7]">Batch Sweep Results</h2>
            <div className="text-xs font-mono tabular-nums text-[#cbe0ba]">
              {batchResults.length} title(s) · {allCollectedBackups.length} file(s) · {formatBytes(totalBytesDownloaded)}
            </div>
          </div>
          <div className="divide-y divide-lime-400/10">
            {batchResults.map((res) => {
              const rep = res.report;
              const isForbidden = rep?.overallStatus === 'forbidden';
              return (
                <div key={res.scid} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center gap-2">
                      {isForbidden && <ShieldAlert className="w-4 h-4 text-red-300 shrink-0" />}
                      <span className="font-medium text-sm text-[#f1fae7] truncate">{res.name}</span>
                      <span className="font-mono text-xs text-[#7f966e] truncate">{res.scid}</span>
                    </div>
                    <p className={`text-xs ${res.error || isForbidden ? 'text-red-300' : 'text-[#9eb58c]'}`}>
                      {res.error ?? rep?.summaryMessage}
                    </p>
                  </div>
                  {rep && (
                    <div className="flex items-center gap-3 text-xs font-mono tabular-nums text-[#cbe0ba] shrink-0">
                      <span>{rep.filesDownloaded} file(s)</span>
                      <span aria-hidden="true">·</span>
                      <span>{formatBytes(rep.totalBytes)}</span>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
}
