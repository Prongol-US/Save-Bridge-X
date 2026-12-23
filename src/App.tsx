import { useCallback, useEffect, useState } from 'react';
import {
  Cloud,
  DownloadCloud,
  KeyRound,
  Search,
  HardDrive,
  FileCode2,
} from 'lucide-react';
import {
  BackupEntry,
  fetchBackups,
  initSession,
  logoutSession,
  SessionSummary,
  TitleRecord,
} from './lib/api';
import { ConnectedStorageView } from './components/ConnectedStorageView';
import { AutoPullView } from './components/AutoPullView';
import { AuthView } from './components/AuthView';
import { TitleDiscoveryView } from './components/TitleDiscoveryView';
import { WgsInspectorView } from './components/WgsInspectorView';
import { SourcePackView } from './components/SourcePackView';

type TabId = 'storage' | 'autopull' | 'auth' | 'titles' | 'wgs' | 'source';

const LOGO_URL = '/assets/aistudio/hgodsx1x0aahxt2-1777025243350_a92969d9.webp';

const NAV_ITEMS: Array<{ id: TabId; label: string; icon: typeof Cloud }> = [
  { id: 'storage', label: 'Connected Storage', icon: Cloud },
  { id: 'autopull', label: 'Auto-Sync Saves', icon: DownloadCloud },
  { id: 'auth', label: 'Session & Auth', icon: KeyRound },
  { id: 'titles', label: 'Title Discovery', icon: Search },
  { id: 'wgs', label: 'Backup & WGS', icon: HardDrive },
  { id: 'source', label: 'Windows Code Pack', icon: FileCode2 },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>('storage');
  const [summary, setSummary] = useState<SessionSummary | null>(null);
  const [initError, setInitError] = useState<string | null>(null);
  const [backups, setBackups] = useState<BackupEntry[]>([]);

  const [xuid, setXuid] = useState('');
  const [scid, setScid] = useState('00000000-0000-0000-0000-000000000000');
  const [pfn, setPfn] = useState('');
  const [contractVersion, setContractVersion] = useState('107');

  const refreshBackups = useCallback(async () => {
    try {
      const list = await fetchBackups();
      setBackups(list);
    } catch {
      // ignore if session not ready
    }
  }, []);

  const bootstrapSession = useCallback(async () => {
    setInitError(null);
    try {
      const s = await initSession();
      setSummary(s);
      await refreshBackups();
    } catch (err) {
      setInitError(err instanceof Error ? err.message : 'Unable to initialize server session.');
    }
  }, [refreshBackups]);

  useEffect(() => {
    void bootstrapSession();
  }, [bootstrapSession]);

  function handleSummaryUpdate(next: SessionSummary) {
    setSummary(next);
    if (next.xuid && !xuid) {
      setXuid(next.xuid);
    }
  }

  async function handleResetSession() {
    await logoutSession();
    setXuid('');
    await bootstrapSession();
  }

  function handleSelectTitle(title: TitleRecord) {
    if (title.scid) setScid(title.scid);
    if (title.pfn) setPfn(title.pfn);
    if (summary?.xuid) setXuid(summary.xuid);
    setActiveTab('storage');
  }

  function handlePullTitle(title: TitleRecord) {
    if (title.scid) setScid(title.scid);
    if (title.pfn) setPfn(title.pfn);
    if (summary?.xuid) setXuid(summary.xuid);
    setActiveTab('autopull');
  }

  const activeNav = NAV_ITEMS.find((n) => n.id === activeTab) ?? NAV_ITEMS[0];

  return (
    <div className="min-h-screen text-[#edf5e6] flex flex-col lg:flex-row">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 border-r border-lime-400/15 bg-[#070b05]/85 backdrop-blur-xl">
        <div className="h-16 px-5 flex items-center gap-3 border-b border-lime-400/12">
          <img
            src={LOGO_URL}
            alt="Xbox glass sphere emblem"
            referrerPolicy="no-referrer"
            className="w-9 h-9 rounded-full object-cover ring-1 ring-lime-300/40 shadow-[0_0_16px_rgba(163,240,36,0.28)] shrink-0"
          />
          <span className="font-display font-semibold tracking-tight text-[#f2fae9] text-sm whitespace-nowrap">
            Connected Storage
          </span>
        </div>

        <nav className="p-3 space-y-1 flex-1" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`w-full flex items-center gap-2.5 px-3 py-2.5 text-sm rounded-lg transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-lime-400/14 text-[#dcffa0] font-medium border border-lime-300/35 shadow-[inset_0_1px_0_rgba(220,255,160,0.16)]'
                    : 'text-[#9eb48c] border border-transparent hover:bg-lime-400/8 hover:text-[#eaf6de]'
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-[#b6f746]' : ''}`} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-lime-400/12 text-xs space-y-1 text-[#9cb38a]">
          <div className="font-medium text-[#edf5e6]">
            {summary?.hasXstsToken ? summary.gamertag || summary.xuid : 'Unsigned Session'}
          </div>
          <div className="font-mono text-[#7c946b] truncate">
            {summary?.hasXstsToken ? `XUID ${summary.xuid}` : 'PoP signer ready'}
          </div>
          {summary && summary.activeLocks.length > 0 && (
            <div className="text-amber-300 font-medium pt-1">
              {summary.activeLocks.length} active lock held
            </div>
          )}
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar Contract: Breadcrumb on left, 1 primary action on right */}
        <header className="h-16 px-4 lg:px-8 border-b border-lime-400/12 bg-[#070b05]/75 backdrop-blur-xl flex items-center justify-between gap-6 shrink-0">
          <div className="flex items-center gap-2.5 text-sm min-w-0">
            <img
              src={LOGO_URL}
              alt="Xbox glass sphere emblem"
              referrerPolicy="no-referrer"
              className="lg:hidden w-7 h-7 rounded-full object-cover ring-1 ring-lime-300/40 shrink-0"
            />
            <span className="text-[#869f73] whitespace-nowrap hidden sm:inline">Workbench</span>
            <span className="text-lime-400/30 hidden sm:inline" aria-hidden="true">/</span>
            <span className="font-medium text-[#f2fae9] truncate whitespace-nowrap">
              {activeNav.label}
            </span>
          </div>

          <button
            type="button"
            onClick={() => setActiveTab(activeTab === 'source' ? 'storage' : 'source')}
            className="xbox-btn-primary px-4 py-1.5 text-xs font-semibold rounded-md whitespace-nowrap shrink-0"
          >
            {activeTab === 'source' ? 'Back to Client' : 'Export Windows Code'}
          </button>
        </header>

        {/* Mobile / Tablet Navigation Bar */}
        <nav
          className="lg:hidden flex items-center gap-1 px-3 py-2 border-b border-lime-400/12 bg-[#070b05]/80 overflow-x-auto"
          aria-label="Mobile navigation"
        >
          {NAV_ITEMS.map((item) => {
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-lime-400/15 text-[#dcffa0] border border-lime-300/35'
                    : 'text-[#9eb48c] border border-transparent hover:bg-lime-400/8'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-6xl w-full mx-auto">
          {initError && (
            <div className="mb-6 p-3 rounded-lg border border-red-400/35 bg-red-950/50 text-xs text-red-200">
              {initError}
            </div>
          )}

          {activeTab === 'storage' && (
            <ConnectedStorageView
              summary={summary}
              xuid={xuid}
              scid={scid}
              pfn={pfn}
              contractVersion={contractVersion}
              onChangeXuid={setXuid}
              onChangeScid={setScid}
              onChangePfn={setPfn}
              onChangeContractVersion={setContractVersion}
              onSummaryUpdate={handleSummaryUpdate}
              onJumpToAuth={() => setActiveTab('auth')}
              onJumpToAutoPull={() => setActiveTab('autopull')}
              onBackupCreated={() => {
                void refreshBackups();
              }}
            />
          )}

          {activeTab === 'autopull' && (
            <AutoPullView
              summary={summary}
              xuid={xuid}
              scid={scid}
              pfn={pfn}
              contractVersion={contractVersion}
              onChangeXuid={setXuid}
              onChangeScid={setScid}
              onChangePfn={setPfn}
              onChangeContractVersion={setContractVersion}
              onSummaryUpdate={handleSummaryUpdate}
              onJumpToAuth={() => setActiveTab('auth')}
              onBackupCreated={() => {
                void refreshBackups();
              }}
            />
          )}

          {activeTab === 'auth' && (
            <AuthView
              summary={summary}
              onSummaryUpdate={handleSummaryUpdate}
              onResetSession={handleResetSession}
            />
          )}

          {activeTab === 'titles' && (
            <TitleDiscoveryView
              summary={summary}
              activeScid={scid}
              onSelectTitle={handleSelectTitle}
              onPullTitle={handlePullTitle}
              onJumpToAuth={() => setActiveTab('auth')}
            />
          )}

          {activeTab === 'wgs' && (
            <WgsInspectorView
              summary={summary}
              backups={backups}
              onRefreshBackups={refreshBackups}
            />
          )}

          {activeTab === 'source' && (
            <SourcePackView
              xuid={xuid || summary?.xuid || ''}
              scid={scid}
              pfn={pfn}
              contractVersion={contractVersion}
              relyingParty={summary?.relyingParty || 'http://xboxlive.com'}
            />
          )}
        </main>
      </div>
    </div>
  );
}
