import { assertAllowedXboxUrl, ServerSession } from './xboxAuth.ts';
import {
  BackupEntry,
  buildConnectedStoragePath,
  saveBackupSnapshot,
} from './connectedStorage.ts';
import { sha256Hex, signXboxRequest } from './xboxCrypto.ts';

export interface AutoPullItem {
  stage: 'list_containers' | 'atom_map' | 'download_atom';
  subpath: string;
  containerName?: string;
  status: number;
  ok: boolean;
  sizeBytes: number;
  sha256: string | null;
  backupId: string | null;
  diagnosis: string;
}

export interface AutoPullReport {
  xuid: string;
  scid: string;
  pfn: string;
  contractVersion: string;
  startedAt: string;
  finishedAt: string;
  containersDiscovered: number;
  atomsDiscovered: number;
  filesDownloaded: number;
  totalBytes: number;
  overallStatus: 'success' | 'partial' | 'empty' | 'forbidden' | 'not_found' | 'error';
  summaryMessage: string;
  items: AutoPullItem[];
  backups: BackupEntry[];
}

const MAX_CONTAINERS = 25;
const MAX_ATOMS_PER_CONTAINER = 50;
const MAX_TOTAL_BYTES = 64 * 1024 * 1024;
const SAFE_SEGMENT_RE = /^[a-zA-Z0-9._\-~(),]+$/;

function sanitizeDiscoveredPath(raw: string): string | null {
  const cleaned = raw.trim().replace(/^\/+/, '');
  if (!cleaned || cleaned.length > 260) return null;
  if (cleaned.includes('..') || cleaned.includes('\\') || cleaned.includes('\0') || cleaned.includes('@')) {
    return null;
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(cleaned)) return null;
  const parts = cleaned.split('/').filter(Boolean);
  if (parts.length === 0 || !parts.every((p) => SAFE_SEGMENT_RE.test(p))) {
    return null;
  }
  return parts.join('/');
}

function extractNamesFromJson(obj: unknown, mode: 'containers' | 'atoms'): string[] {
  const found = new Set<string>();

  const containerKeys = ['blobs', 'containers', 'items', 'values', 'data'];
  const nameFields =
    mode === 'containers'
      ? ['fileName', 'containerName', 'name', 'displayName', 'path']
      : ['atomId', 'atomName', 'fileName', 'name', 'id', 'blobName', 'path', 'guid'];

  function pushString(val: unknown) {
    if (typeof val === 'string') {
      const safe = sanitizeDiscoveredPath(val);
      if (safe && safe.toLowerCase() !== 'lock') {
        found.add(safe);
      }
    }
  }

  function walk(node: unknown, depth: number) {
    if (depth > 5 || node == null) return;
    if (Array.isArray(node)) {
      for (const el of node) {
        if (typeof el === 'string') {
          pushString(el);
        } else {
          walk(el, depth + 1);
        }
      }
      return;
    }
    if (typeof node !== 'object') return;
    const rec = node as Record<string, unknown>;

    if (mode === 'atoms' && rec.atoms && typeof rec.atoms === 'object') {
      const atomsObj = rec.atoms as Record<string, unknown>;
      if (!Array.isArray(atomsObj)) {
        for (const key of Object.keys(atomsObj)) {
          const val = atomsObj[key];
          if (typeof val === 'string') pushString(val);
          else if (val && typeof val === 'object') {
            const inner = val as Record<string, unknown>;
            pushString(inner.atomId ?? inner.id ?? inner.name ?? key);
          } else {
            pushString(key);
          }
        }
      } else {
        walk(atomsObj, depth + 1);
      }
    }

    for (const f of nameFields) {
      if (f in rec) {
        pushString(rec[f]);
      }
    }

    for (const key of containerKeys) {
      if (key in rec) {
        walk(rec[key], depth + 1);
      }
    }
  }

  walk(obj, 0);
  return Array.from(found);
}

function extractNamesFromXml(xmlText: string, mode: 'containers' | 'atoms'): string[] {
  const found = new Set<string>();
  const tags =
    mode === 'containers'
      ? ['fileName', 'containerName', 'name', 'displayName']
      : ['atomId', 'atomName', 'fileName', 'name', 'id', 'guid'];
  for (const tag of tags) {
    const re = new RegExp(`<${tag}>([^<]{1,260})</${tag}>`, 'gi');
    let match: RegExpExecArray | null;
    while ((match = re.exec(xmlText)) !== null) {
      const safe = sanitizeDiscoveredPath(match[1]);
      if (safe && safe.toLowerCase() !== 'lock') {
        found.add(safe);
      }
    }
  }
  return Array.from(found);
}

export function extractDiscoveredEntries(
  buf: Buffer,
  contentType: string,
  mode: 'containers' | 'atoms'
): string[] {
  if (buf.length === 0) return [];
  const text = buf.toString('utf8').trim();
  if (!text) return [];
  const ct = contentType.toLowerCase();

  if (ct.includes('json') || text.startsWith('{') || text.startsWith('[')) {
    try {
      return extractNamesFromJson(JSON.parse(text), mode);
    } catch {
      return [];
    }
  }
  if (ct.includes('xml') || text.startsWith('<')) {
    return extractNamesFromXml(text, mode);
  }
  return [];
}

function shortDiagnosis(status: number): string {
  if (status >= 200 && status < 300) return 'Downloaded successfully.';
  if (status === 401) return 'Unauthorized (401): XSTS token or Signature rejected or expired.';
  if (status === 403) {
    return 'Forbidden (403): Microsoft denied access for this title with a consumer XSTS token.';
  }
  if (status === 404) return 'Not Found (404): No cloud save data exists at this endpoint.';
  if (status === 423) return 'Locked (423): Another device or Quick Resume session holds the lock.';
  if (status === 429) return 'Rate Limited (429): Too many requests; retry shortly.';
  return `HTTP ${status} returned by Connected Storage.`;
}

async function signedGet(
  session: ServerSession,
  xuid: string,
  scid: string,
  subpath: string,
  contractVersion: string,
  pfn: string
): Promise<{ status: number; ok: boolean; contentType: string; body: Buffer }> {
  const { fullUrl, pathAndQuery } = buildConnectedStoragePath(xuid, scid, subpath);
  assertAllowedXboxUrl(fullUrl.toString());
  const authHeader = `XBL3.0 x=${session.uhs};${session.xstsToken}`;
  const sig = signXboxRequest(session.keyPair, 'GET', pathAndQuery, authHeader, Buffer.alloc(0));

  const headers: Record<string, string> = {
    Authorization: authHeader,
    'x-xbl-contract-version': contractVersion,
    Signature: sig.headerValue,
    Accept: 'application/json, application/xml, application/octet-stream, */*',
  };
  if (pfn) {
    headers['x-xbl-pfn'] = pfn;
  }

  const resp = await fetch(fullUrl, { method: 'GET', headers });
  const body = Buffer.from(await resp.arrayBuffer());
  return {
    status: resp.status,
    ok: resp.ok,
    contentType: resp.headers.get('content-type') ?? '',
    body,
  };
}

/**
 * Automated strictly read-only Xbox Connected Storage pull:
 * 1) GET .../scids/{scid}               -> list containers
 * 2) GET .../scids/{scid}/{container}   -> fetch atom/blob map
 * 3) GET .../scids/{scid}/{atom_id}     -> download raw save blobs + SHA-256 backup
 */
export async function autoPullCloudSaves(
  session: ServerSession,
  params: { xuid: string; scid: string; pfn?: string; contractVersion?: string }
): Promise<AutoPullReport> {
  if (!session.xstsToken || !session.uhs) {
    throw new Error('Sign in and acquire an XSTS token first before pulling cloud saves.');
  }

  const xuid = params.xuid.trim() || session.xuid || '';
  const scid = params.scid.trim().toLowerCase();
  const pfn = (params.pfn ?? '').trim();
  const contractVersion = /^\d{1,5}$/.test((params.contractVersion ?? '').trim())
    ? (params.contractVersion ?? '').trim()
    : '107';

  // Validate root path upfront
  buildConnectedStoragePath(xuid, scid, '');

  const startedAt = new Date().toISOString();
  const items: AutoPullItem[] = [];
  const backups: BackupEntry[] = [];
  let totalBytes = 0;

  // Step 1: List containers at SCID root
  const rootResp = await signedGet(session, xuid, scid, '', contractVersion, pfn);
  let rootBackup: BackupEntry | null = null;
  if (rootResp.ok && rootResp.body.length > 0) {
    rootBackup = saveBackupSnapshot(xuid, scid, 'AUTO_LIST', '', rootResp.body, rootResp.status);
    backups.push(rootBackup);
    totalBytes += rootResp.body.length;
  }

  items.push({
    stage: 'list_containers',
    subpath: '(root)',
    status: rootResp.status,
    ok: rootResp.ok,
    sizeBytes: rootResp.body.length,
    sha256: rootResp.body.length > 0 ? sha256Hex(rootResp.body) : null,
    backupId: rootBackup?.id ?? null,
    diagnosis: shortDiagnosis(rootResp.status),
  });

  if (!rootResp.ok) {
    const overallStatus =
      rootResp.status === 403 ? 'forbidden' : rootResp.status === 404 ? 'not_found' : 'error';
    return {
      xuid,
      scid,
      pfn,
      contractVersion,
      startedAt,
      finishedAt: new Date().toISOString(),
      containersDiscovered: 0,
      atomsDiscovered: 0,
      filesDownloaded: 0,
      totalBytes,
      overallStatus,
      summaryMessage: shortDiagnosis(rootResp.status),
      items,
      backups,
    };
  }

  const containers = extractDiscoveredEntries(rootResp.body, rootResp.contentType, 'containers').slice(
    0,
    MAX_CONTAINERS
  );

  if (containers.length === 0) {
    return {
      xuid,
      scid,
      pfn,
      contractVersion,
      startedAt,
      finishedAt: new Date().toISOString(),
      containersDiscovered: 0,
      atomsDiscovered: 0,
      filesDownloaded: backups.length,
      totalBytes,
      overallStatus: backups.length > 0 ? 'empty' : 'empty',
      summaryMessage:
        'Root listing responded HTTP 200, but no container names matched the JSON/XML schema. Download the raw root snapshot in Backup & WGS to inspect its format.',
      items,
      backups,
    };
  }

  let atomsDiscovered = 0;
  let downloadedAtoms = 0;

  // Step 2 & 3: Fetch each container's atom map and download every referenced atom
  for (const container of containers) {
    if (totalBytes >= MAX_TOTAL_BYTES) break;

    const mapResp = await signedGet(session, xuid, scid, container, contractVersion, pfn);
    let mapBackup: BackupEntry | null = null;
    if (mapResp.ok && mapResp.body.length > 0) {
      mapBackup = saveBackupSnapshot(xuid, scid, 'AUTO_MAP', container, mapResp.body, mapResp.status);
      backups.push(mapBackup);
      totalBytes += mapResp.body.length;
    }

    items.push({
      stage: 'atom_map',
      subpath: container,
      containerName: container,
      status: mapResp.status,
      ok: mapResp.ok,
      sizeBytes: mapResp.body.length,
      sha256: mapResp.body.length > 0 ? sha256Hex(mapResp.body) : null,
      backupId: mapBackup?.id ?? null,
      diagnosis: shortDiagnosis(mapResp.status),
    });

    if (!mapResp.ok) continue;

    const atoms = extractDiscoveredEntries(mapResp.body, mapResp.contentType, 'atoms').slice(
      0,
      MAX_ATOMS_PER_CONTAINER
    );
    atomsDiscovered += atoms.length;

    for (const atomId of atoms) {
      if (totalBytes >= MAX_TOTAL_BYTES) break;
      // Avoid re-downloading the exact container path itself
      if (atomId === container) continue;

      const atomResp = await signedGet(session, xuid, scid, atomId, contractVersion, pfn);
      let atomBackup: BackupEntry | null = null;
      if (atomResp.ok && atomResp.body.length > 0) {
        atomBackup = saveBackupSnapshot(
          xuid,
          scid,
          'AUTO_ATOM',
          atomId,
          atomResp.body,
          atomResp.status
        );
        backups.push(atomBackup);
        totalBytes += atomResp.body.length;
        downloadedAtoms += 1;
      }

      items.push({
        stage: 'download_atom',
        subpath: atomId,
        containerName: container,
        status: atomResp.status,
        ok: atomResp.ok,
        sizeBytes: atomResp.body.length,
        sha256: atomResp.body.length > 0 ? sha256Hex(atomResp.body) : null,
        backupId: atomBackup?.id ?? null,
        diagnosis: shortDiagnosis(atomResp.status),
      });
    }
  }

  const anyFailed = items.some((i) => !i.ok);
  const overallStatus =
    backups.length === 0 ? 'error' : anyFailed ? 'partial' : 'success';
  const summaryMessage =
    downloadedAtoms > 0
      ? `Pulled ${containers.length} container(s) and downloaded ${downloadedAtoms} save atom(s) (${totalBytes.toLocaleString()} bytes).`
      : `Listed ${containers.length} container(s) and saved ${backups.length} metadata snapshot(s).`;

  return {
    xuid,
    scid,
    pfn,
    contractVersion,
    startedAt,
    finishedAt: new Date().toISOString(),
    containersDiscovered: containers.length,
    atomsDiscovered,
    filesDownloaded: backups.length,
    totalBytes,
    overallStatus,
    summaryMessage,
    items,
    backups,
  };
}
