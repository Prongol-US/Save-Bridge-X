import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  Download,
  DownloadCloud,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import {
  autoPullBatch,
  autoPullSaves,
  AutoPullReport,
  BackupEntry,
  BatchPullResult,
  downloadBackupBlob,
  downloadBackupBundleZip,
  fetchTitles,
  SessionSummary,
  TitleRecord,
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
  const [mode, setMode] = useState<'single' | 'batch'>('single');
  const [titles, setTitles] = useState<TitleRecord[]>([]);
  const [selectedScids, setSelectedScids] = useState<Record<string, boolean>>({});
  const [loadingTitles, setLoadingTitles] = useState(false);

  const [pulling, setPulling] = useState(false);
  const [bundling, setBundling] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [singleReport, setSingleReport] = useState<AutoPullReport | null>(null);
  const [batchResults, setBatchResults] = useState<BatchPullResult[] | null>(null);

  const effectiveXuid = xuid || summary?.xuid || '';
  const authenticated = Boolean(summary?.hasXstsToken);

  const pullableTitles = useMemo(() => titles.filter((t) => Boolean(t.scid)), [titles]);

  const allCollectedBackups = useMemo<BackupEntry[]>(() => {
    if (mode === 'single') {
      return singleReport?.backups ?? [];
    }
    const list: BackupEntry[] = [];
    for (const res of batchResults ?? []) {
      if (res.report?.backups) {
        list.push(...res.report.backups);
      }
    }
    return list;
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
        .map((t) => ({
          name: t.name,
          scid: t.scid!,
          pfn: t.pfn ?? '',
        })),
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

  async function handleAutoPull() {
    setErrorMsg(null);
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
        mode === 'single' ? `xbox-saves-${scid.trim().slice(0, 8)}` : `xbox-saves-batch`;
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

  const totalBytesDownloaded = allCollectedBackups.reduce((sum, b) => sum + b.sizeBytes, 0);
  const stepDoneAuth = authenticated;
  const stepDoneHistory = pullableTitles.length > 0;
  const stepDonePull = mode === 'single' ? Boolean(singleReport) : Boolean(batchResults);
  const stepDoneBundle = allCollectedBackups.length > 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[#f4fced] text-balance">
            Automated Cloud Save Pull
          </h1>
          <p className="mt-1 text-sm text-[#9eb58c] max-w-3xl">
            Strictly read-only pipeline that asks Xbox Connected Storage for your containers, resolves
            each atom map, downloads every save blob with SHA-256 verification, and packages the result
            into a single ZIP archive.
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
            { num: '1', label: 'Sign In', detail: authenticated ? summary?.gamertag || 'XSTS active' : 'Device Code', done: stepDoneAuth },
            { num: '2', label: 'Play History', detail: stepDoneHistory ? `${pullableTitles.length} titles loaded` : 'Optional for batch', done: stepDoneHistory },
            { num: '3', label: 'Auto-Pull (GET)', detail: stepDonePull ? `${allCollectedBackups.length} file(s)` : 'No /lock acquired', done: stepDonePull },
            { num: '4', label: 'Download Bundle', detail: stepDoneBundle ? formatBytes(totalBytesDownloaded) : 'ZIP + manifest.json', done: stepDoneBundle },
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

      {/* Honest technical boundary notice */}
      <div className="rounded-lg p-4 border border-amber-400/25 bg-amber-950/25 backdrop-blur-md flex items-start gap-3">
        <AlertTriangle className="w-4 h-4 text-amber-300 mt-0.5 shrink-0" />
        <div className="text-xs leading-relaxed text-amber-100/90">
          <span className="font-semibold text-amber-200">Read-only &amp; honest diagnostics:</span>{' '}
          Auto-pull sends only signed <span className="font-mono">GET</span> requests and never calls{' '}
          <span className="font-mono">/lock</span>, <span className="font-mono">PUT</span>, or{' '}
          <span className="font-mono">DELETE</span>. Restricted console-only retail titles frequently
          return <span className="font-mono">HTTP 403</span> to consumer XSTS tokens; when that happens,
          the exact status is surfaced below without generating placeholder saves.
        </div>
      </div>

      {/* Controls Card */}
      <section className="xbox-glass rounded-xl p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-lime-400/12">
          <div className="flex items-center gap-1 p-1 bg-[#060a04] border border-lime-400/16 rounded-md">
            <button
              type="button"
              onClick={() => setMode('single')}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                mode === 'single'
                  ? 'bg-lime-400/20 text-[#dcffa0] border border-lime-300/35'
                  : 'text-[#8eaa78] hover:text-[#e6f5d8]'
              }`}
            >
              Selected Target
            </button>
            <button
              type="button"
              onClick={() => setMode('batch')}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                mode === 'batch'
                  ? 'bg-lime-400/20 text-[#dcffa0] border border-lime-300/35'
                  : 'text-[#8eaa78] hover:text-[#e6f5d8]'
              }`}
            >
              Batch From Title History
            </button>
          </div>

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
                ? 'Pulling From Xbox...'
                : mode === 'single'
                  ? 'Auto-Pull Saves'
                  : `Pull ${selectedBatchTargets.length > 0 ? selectedBatchTargets.length : 'Recent'} Title(s)`}
            </button>
          </div>
        </div>

        {mode === 'single' ? (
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
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="text-xs text-[#9eb58c]">
                Load your Xbox Live play history, choose which titles to query (up to 10 per batch),
                and run a read-only sweep across each SCID.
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

            {pullableTitles.length > 0 ? (
              <div className="max-h-56 overflow-y-auto border border-lime-400/15 rounded-lg divide-y divide-lime-400/10 bg-[#050803]/60">
                {pullableTitles.map((t) => {
                  const key = t.scid!.toLowerCase();
                  const checked = Boolean(selectedScids[key]);
                  return (
                    <label
                      key={`${t.titleId}-${key}`}
                      className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-xs hover:bg-lime-400/6 cursor-pointer"
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <input
                          type="checkbox"
                          checked={checked}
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
            ) : (
              <div className="p-4 rounded-lg border border-dashed border-lime-400/20 bg-[#050803]/50 text-xs text-[#8eaa78] text-center">
                {authenticated
                  ? 'Click "Load Play History" to select specific games, or click the Pull button to sweep your most recent titles automatically.'
                  : 'Sign in on Session & Auth to load your Xbox Live play history.'}
              </div>
            )}
          </div>
        )}

        {errorMsg && (
          <div className="p-3 rounded-md border border-red-400/35 bg-red-950/50 text-xs text-red-200">
            {errorMsg}
          </div>
        )}
      </section>

      {/* Single Target Results */}
      {mode === 'single' && singleReport && (
        <section className="xbox-glass rounded-xl overflow-hidden">
          <div className="p-4 border-b border-lime-400/12 flex flex-wrap items-center justify-between gap-3 bg-[#060a04]/55">
            <div className="space-y-0.5">
              <h2 className="text-sm font-semibold text-[#f1fae7]">Pull Report</h2>
              <p className="text-xs text-[#9eb58c]">{singleReport.summaryMessage}</p>
            </div>
            <div className="flex items-center gap-3 text-xs font-mono tabular-nums text-[#cbe0ba]">
              <span>{singleReport.containersDiscovered} container(s)</span>
              <span aria-hidden="true">·</span>
              <span>{singleReport.atomsDiscovered} atom(s)</span>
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
                  <th className="py-2.5 px-4 font-medium">SHA-256</th>
                  <th className="py-2.5 px-4 font-medium text-right">File</th>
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
                    <td className="py-2.5 px-4 font-mono text-[#8eaa78] whitespace-nowrap">
                      {item.sha256 ? `${item.sha256.slice(0, 12)}...` : '—'}
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      {item.backupId ? (
                        <button
                          type="button"
                          onClick={() => handleDownloadSingle(item.backupId!)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-[#c9f77e] hover:text-[#060904] hover:bg-[#b6f746] rounded transition-colors"
                        >
                          <Download className="w-3 h-3" />
                          Download
                        </button>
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

      {/* Batch Results */}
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
