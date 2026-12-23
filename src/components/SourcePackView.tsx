import React, { useMemo, useState } from 'react';
import { Copy, Check, Download } from 'lucide-react';
import { buildDesktopSourcePack } from '../lib/desktopTemplates';

interface SourcePackViewProps {
  xuid: string;
  scid: string;
  pfn: string;
  contractVersion: string;
  relyingParty: string;
}

export function SourcePackView({ xuid, scid, pfn, contractVersion, relyingParty }: SourcePackViewProps) {
  const files = useMemo(
    () => buildDesktopSourcePack({ xuid, scid, pfn, contractVersion, relyingParty }),
    [xuid, scid, pfn, contractVersion, relyingParty]
  );

  const [activeId, setActiveId] = useState(files[0].id);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const activeFile = files.find((f) => f.id === activeId) ?? files[0];

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(activeFile.code);
      setCopiedId(activeFile.id);
      setTimeout(() => setCopiedId(null), 1500);
    } catch {
      // ignore clipboard errors
    }
  }

  function handleDownload(filename: string, content: string) {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
          Windows C# & Python Source Pack
        </h1>
        <p className="mt-1 text-sm text-slate-600 max-w-3xl">
          Standalone desktop source files pre-configured with your active target XUID, SCID, PFN,
          and contract version. Run <span className="font-mono text-slate-800">XboxAuthWam.cs</span> on
          Windows 10/11 to broker the signed-in Microsoft account via WAM without a raw password.
        </p>
      </div>

      <section className="border border-slate-200 bg-white rounded-lg overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-b border-slate-200 bg-slate-50/70">
          <div className="flex items-center gap-1 overflow-x-auto">
            {files.map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setActiveId(f.id)}
                className={`px-3 py-1.5 text-xs font-mono font-medium rounded-md whitespace-nowrap shrink-0 transition-colors ${
                  activeFile.id === f.id
                    ? 'bg-white text-slate-900 border border-slate-200 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {f.filename}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-800 bg-white border border-slate-300 rounded-md hover:bg-slate-50 whitespace-nowrap"
            >
              {copiedId === activeFile.id ? (
                <Check className="w-3.5 h-3.5 text-emerald-700" />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )}
              {copiedId === activeFile.id ? 'Copied' : 'Copy Code'}
            </button>
            <button
              type="button"
              onClick={() => handleDownload(activeFile.filename, activeFile.code)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-emerald-700 rounded-md hover:bg-emerald-800 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              Download File
            </button>
          </div>
        </div>

        <div className="px-5 py-3 border-b border-slate-100 text-xs text-slate-600">
          {activeFile.description}
        </div>

        <pre className="p-5 text-xs font-mono bg-slate-950 text-slate-100 overflow-x-auto max-h-[560px] leading-relaxed">
          {activeFile.code}
        </pre>
      </section>

      <section className="border border-slate-200 bg-white rounded-lg p-5 space-y-3">
        <h2 className="text-sm font-semibold text-slate-900">Safety Checklist Before Writing to Retail Cloud Saves</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs text-slate-700 leading-relaxed">
          <div className="space-y-1">
            <h3 className="font-semibold text-slate-900">Stale Locks & Quick Resume</h3>
            <p>
              Force-quit the game on Xbox Series X|S (never leave it suspended in Quick Resume) before acquiring
              a lock or launching after an upload. Always release <span className="font-mono">/lock</span> inside
              a <span className="font-mono">finally</span> block.
            </p>
          </div>
          <div className="space-y-1">
            <h3 className="font-semibold text-slate-900">Inner Save Checksums & Backups</h3>
            <p>
              Verify round-trip integrity on an unmodified copy first. Keep timestamped SHA-256 backups outside
              <span className="font-mono"> wgs\</span> and test edits on a manual slot rather than your sole autosave.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
