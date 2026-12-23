import { useCallback, useEffect, useState } from 'react';
import {
  Cloud,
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
import { AuthView } from './components/AuthView';
import { TitleDiscoveryView } from './components/TitleDiscoveryView';
import { WgsInspectorView } from './components/WgsInspectorView';
import { SourcePackView } from './components/SourcePackView';

type TabId = 'storage' | 'auth' | 'titles' | 'wgs' | 'source';

const NAV_ITEMS: Array<{ id: TabId; label: string; icon: typeof Cloud }> = [
  { id: 'storage', label: 'Connected Storage', icon: Cloud },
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

  const activeNav = NAV_ITEMS.find((n) => n.id === activeTab) ?? NAV_ITEMS[0];

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col lg:flex-row">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 border-r border-slate-200 bg-white">
        <div className="h-14 px-5 flex items-center border-b border-slate-200">
          <span className="font-display font-semibold tracking-tight text-slate-900 text-sm whitespace-nowrap">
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
                className={`w-full flex items-center gap-2.5 px-3 py-2 text-sm rounded-md transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-emerald-50 text-emerald-900 font-medium'
                    : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 text-xs space-y-1 text-slate-600">
          <div className="font-medium text-slate-900">
            {summary?.hasXstsToken ? summary.gamertag || summary.xuid : 'Unsigned Session'}
          </div>
          <div className="font-mono text-slate-500 truncate">
            {summary?.hasXstsToken ? `XUID ${summary.xuid}` : 'PoP signer ready'}
          </div>
          {summary && summary.activeLocks.length > 0 && (
            <div className="text-amber-700 font-medium pt-1">
              {summary.activeLocks.length} active lock held
            </div>
          )}
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar Contract: Breadcrumb on left, 1 primary action on right */}
        <header className="h-14 px-4 lg:px-8 border-b border-slate-200 bg-white flex items-center justify-between gap-6 shrink-0">
          <div className="flex items-center gap-2 text-sm min-w-0">
            <span className="text-slate-500 whitespace-nowrap hidden sm:inline">Workbench</span>
            <span className="text-slate-300 hidden sm:inline" aria-hidden="true">/</span>
            <span className="font-medium text-slate-900 truncate whitespace-nowrap">
              {activeNav.label}
            </span>
          </div>

          <button
            type="button"
            onClick={() => setActiveTab(activeTab === 'source' ? 'storage' : 'source')}
            className="px-3.5 py-1.5 text-xs font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            {activeTab === 'source' ? 'Back to Client' : 'Export Windows Code'}
          </button>
        </header>

        {/* Mobile / Tablet Navigation Bar */}
        <nav
          className="lg:hidden flex items-center gap-1 px-3 py-2 border-b border-slate-200 bg-white overflow-x-auto"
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
                  active ? 'bg-emerald-50 text-emerald-900' : 'text-slate-600 hover:bg-slate-100'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-6xl w-full mx-auto">
          {initError && (
            <div className="mb-6 p-3 rounded-md border border-red-200 bg-red-50 text-xs text-red-900">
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
