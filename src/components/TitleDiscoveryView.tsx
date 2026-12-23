import React, { useMemo, useState } from 'react';
import { RefreshCw, Search, ArrowRight } from 'lucide-react';
import { fetchTitles, SessionSummary, TitleRecord } from '../lib/api';

interface TitleDiscoveryViewProps {
  summary: SessionSummary | null;
  activeScid: string;
  onSelectTitle: (title: TitleRecord) => void;
  onJumpToAuth: () => void;
}

export function TitleDiscoveryView({
  summary,
  activeScid,
  onSelectTitle,
  onJumpToAuth,
}: TitleDiscoveryViewProps) {
  const [titles, setTitles] = useState<TitleRecord[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [deviceFilter, setDeviceFilter] = useState('All');

  async function handleLoadTitles() {
    setErrorMsg(null);
    setLoading(true);
    try {
      const list = await fetchTitles();
      setTitles(list);
      setLoaded(true);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to fetch Title Hub history.');
    } finally {
      setLoading(false);
    }
  }

  const deviceOptions = useMemo(() => {
    const set = new Set<string>();
    titles.forEach((t) => t.devices.forEach((d) => set.add(d)));
    return ['All', ...Array.from(set).sort()];
  }, [titles]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return titles.filter((t) => {
      if (deviceFilter !== 'All' && !t.devices.includes(deviceFilter)) return false;
      if (!q) return true;
      return (
        t.name.toLowerCase().includes(q) ||
        (t.scid ?? '').toLowerCase().includes(q) ||
        t.titleId.toLowerCase().includes(q) ||
        (t.titleIdHex ?? '').toLowerCase().includes(q) ||
        (t.pfn ?? '').toLowerCase().includes(q)
      );
    });
  }, [titles, search, deviceFilter]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Title Hub Discovery
          </h1>
          <p className="mt-1 text-sm text-slate-600 max-w-3xl">
            Query <span className="font-mono text-slate-800">titlehub.xboxlive.com</span> to resolve
            each played game&apos;s SCID, hex Title ID, and Package Family Name for Connected Storage requests.
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {!summary?.hasXstsToken ? (
            <button
              type="button"
              onClick={onJumpToAuth}
              className="px-4 py-2 text-xs font-medium text-white bg-emerald-700 rounded-md hover:bg-emerald-800 whitespace-nowrap"
            >
              Authenticate First
            </button>
          ) : (
            <button
              type="button"
              onClick={handleLoadTitles}
              disabled={loading}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-emerald-700 rounded-md hover:bg-emerald-800 disabled:opacity-50 whitespace-nowrap"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              {loading ? 'Loading...' : loaded ? 'Refresh History' : 'Load Play History'}
            </button>
          )}
        </div>
      </div>

      {errorMsg && (
        <div className="p-3 rounded-md border border-red-200 bg-red-50 text-xs text-red-900">
          {errorMsg}
        </div>
      )}

      <section className="border border-slate-200 bg-white rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="relative flex-1 max-w-md">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by title name, SCID, Title ID, or PFN..."
              className="w-full pl-9 pr-3 py-1.5 text-xs bg-slate-50 border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-emerald-600/30"
            />
          </div>
          {deviceOptions.length > 1 && (
            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md overflow-x-auto">
              {deviceOptions.slice(0, 6).map((dev) => (
                <button
                  key={dev}
                  type="button"
                  onClick={() => setDeviceFilter(dev)}
                  className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 ${
                    deviceFilter === dev ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {dev}
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="py-2.5 px-4 font-medium">Title</th>
                <th className="py-2.5 px-4 font-medium">Title ID (Hex)</th>
                <th className="py-2.5 px-4 font-medium">SCID</th>
                <th className="py-2.5 px-4 font-medium">Package Family Name</th>
                <th className="py-2.5 px-4 font-medium">Devices</th>
                <th className="py-2.5 px-4 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {!loaded && !loading && (
                <tr>
                  <td colSpan={6} className="py-12 px-4 text-center text-sm text-slate-500">
                    {summary?.hasXstsToken
                      ? 'Click "Load Play History" to fetch titles from your signed-in Xbox Live account.'
                      : 'Sign in on the Session & Auth tab to query your real Xbox Live Title Hub history.'}
                  </td>
                </tr>
              )}
              {loading && (
                <tr>
                  <td colSpan={6} className="py-12 px-4 text-center text-sm text-slate-500">
                    Fetching title history from titlehub.xboxlive.com...
                  </td>
                </tr>
              )}
              {loaded && !loading && filtered.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-12 px-4 text-center text-sm text-slate-500">
                    No matching titles found.
                  </td>
                </tr>
              )}
              {!loading &&
                filtered.map((t) => {
                  const isTarget = Boolean(t.scid && activeScid && t.scid.toLowerCase() === activeScid.toLowerCase());
                  return (
                    <tr
                      key={`${t.titleId}-${t.scid ?? ''}`}
                      className={`hover:bg-slate-50 transition-colors ${isTarget ? 'bg-emerald-50/50' : ''}`}
                    >
                      <td className="py-3 px-4 font-medium text-slate-900 max-w-56 truncate">
                        {t.name}
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums text-slate-700 whitespace-nowrap">
                        {t.titleIdHex ? `0x${t.titleIdHex}` : t.titleId}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-700 whitespace-nowrap">
                        {t.scid || '—'}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-600 max-w-60 truncate">
                        {t.pfn || '—'}
                      </td>
                      <td className="py-3 px-4 text-slate-600 whitespace-nowrap">
                        {t.devices.join(' · ') || '—'}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => onSelectTitle(t)}
                          disabled={!t.scid}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-emerald-800 hover:text-emerald-950 hover:bg-emerald-100 rounded disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap"
                        >
                          {isTarget ? 'Active' : 'Use Target'}
                          <ArrowRight className="w-3 h-3" />
                        </button>
                      </td>
                    </tr>
                  );
                })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
