import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { ActiveLockState, assertAllowedXboxUrl, ServerSession } from './xboxAuth.ts';
import { sha256Hex, SignatureBreakdown, signXboxRequest } from './xboxCrypto.ts';

export interface BackupEntry {
  id: string;
  createdAt: string;
  xuid: string;
  scid: string;
  method: string;
  subpath: string;
  sizeBytes: number;
  sha256: string;
  sourceStatus: number | null;
  filename: string;
}

export interface StorageResponseResult {
  ok: boolean;
  status: number;
  statusText: string;
  durationMs: number;
  url: string;
  method: string;
  requestHeaders: Record<string, string>;
  responseHeaders: Record<string, string>;
  etag: string | null;
  bodyBytesLength: number;
  bodySha256: string;
  bodyTextPreview: string;
  bodyHexPreview: string;
  signatureBreakdown: SignatureBreakdown;
  backupCreated: BackupEntry | null;
  diagnosis: string;
}

const BACKUP_DIR = path.resolve(process.cwd(), '.backups');
const UUID_REGEX = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const XUID_REGEX = /^\d{1,20}$/;
const CONTRACT_REGEX = /^\d{1,5}$/;
const MAX_PREVIEW_BYTES = 16 * 1024;
const MAX_UPLOAD_BYTES = 16 * 1024 * 1024;

function ensureBackupDir(): void {
  if (!fs.existsSync(BACKUP_DIR)) {
    fs.mkdirSync(BACKUP_DIR, { recursive: true });
  }
}

function validateSafeSubpath(raw: string): string {
  const trimmed = raw.trim().replace(/^\/+/, '');
  if (!trimmed) {
    return '';
  }
  if (trimmed.includes('..') || trimmed.includes('\\') || trimmed.includes('\0') || trimmed.includes('@')) {
    throw new Error('Invalid subpath: traversal segments, backslashes, or special characters are rejected.');
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    throw new Error('Invalid subpath: URL schemes are not allowed.');
  }
  // Allow standard REST path chars plus query string for Connected Storage endpoints
  if (!/^[a-zA-Z0-9/_\-.~(),=%&?]+$/.test(trimmed)) {
    throw new Error('Invalid subpath: contains unsupported characters.');
  }
  return trimmed;
}

export function buildConnectedStoragePath(xuid: string, scid: string, subpath: string): {
  fullUrl: URL;
  pathAndQuery: string;
  cleanSubpath: string;
} {
  if (!XUID_REGEX.test(xuid)) {
    throw new Error('XUID must be a numeric string (1-20 digits).');
  }
  if (!UUID_REGEX.test(scid)) {
    throw new Error('SCID must be a valid GUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx).');
  }

  const cleanSubpath = validateSafeSubpath(subpath);
  const basePrefix = `/connectedstorage/users/xuid(${xuid})/scids/${scid.toLowerCase()}`;
  const pathAndQuery = cleanSubpath ? `${basePrefix}/${cleanSubpath}` : basePrefix;
  const fullUrl = assertAllowedXboxUrl(`https://titlestorage.xboxlive.com${pathAndQuery}`);

  // Confirm confinement strictly inside Connected Storage prefix
  if (fullUrl.hostname !== 'titlestorage.xboxlive.com' || !fullUrl.pathname.startsWith(`${basePrefix}`)) {
    throw new Error('Resolved URL escaped Connected Storage path boundary.');
  }

  return { fullUrl, pathAndQuery, cleanSubpath };
}

function formatHexPreview(buf: Buffer, maxBytes: number = 512): string {
  const slice = buf.subarray(0, maxBytes);
  const lines: string[] = [];
  for (let i = 0; i < slice.length; i += 16) {
    const chunk = slice.subarray(i, i + 16);
    const hex = Array.from(chunk)
      .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
      .join(' ')
      .padEnd(16 * 3 - 1, ' ');
    const ascii = Array.from(chunk)
      .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.'))
      .join('');
    lines.push(`${i.toString(16).padStart(6, '0').toUpperCase()}  ${hex}  ${ascii}`);
  }
  if (buf.length > maxBytes) {
    lines.push(`... (${buf.length - maxBytes} more bytes omitted from preview)`);
  }
  return lines.join('\n');
}

function diagnoseStatus(status: number, method: string): string {
  if (status >= 200 && status < 300) {
    return 'Request accepted by Xbox Connected Storage.';
  }
  if (status === 401) {
    return 'Unauthorized (401): The XSTS token or ECDSA Proof-of-Possession Signature was rejected or expired. Re-run token exchange.';
  }
  if (status === 403) {
    return 'Forbidden (403): Xbox Connected Storage rejected the request claims. Consumer XSTS tokens often lack title-scoped or device/sandbox claims required for retail title saves.';
  }
  if (status === 404) {
    return 'Not Found (404): No container, atom, or save path exists at that subpath for this XUID and SCID.';
  }
  if (status === 409) {
    return 'Conflict (409): ETag/If-Match mismatch or container version conflict. Pull the latest state before retrying.';
  }
  if (status === 412) {
    return 'Precondition Failed (412): The cloud object changed since your last ETag read. Re-fetch before overwriting.';
  }
  if (status === 423) {
    return 'Locked (423): Another device (likely Xbox console or Quick Resume session) currently holds the Connected Storage lock.';
  }
  if (status === 429) {
    return 'Rate Limited (429): Too many requests sent to titlestorage.xboxlive.com. Wait before retrying.';
  }
  return `Unexpected HTTP ${status} response for ${method}. Inspect response headers and body for exact service error details.`;
}

function readBackupIndex(): BackupEntry[] {
  ensureBackupDir();
  const idxPath = path.join(BACKUP_DIR, 'index.json');
  if (!fs.existsSync(idxPath)) return [];
  try {
    const raw = JSON.parse(fs.readFileSync(idxPath, 'utf8'));
    return Array.isArray(raw) ? raw : [];
  } catch {
    return [];
  }
}

function writeBackupIndex(entries: BackupEntry[]): void {
  ensureBackupDir();
  const idxPath = path.join(BACKUP_DIR, 'index.json');
  const tmpPath = path.join(BACKUP_DIR, 'index.json.tmp');
  fs.writeFileSync(tmpPath, JSON.stringify(entries, null, 2), 'utf8');
  fs.renameSync(tmpPath, idxPath);
}

export function saveBackupSnapshot(
  xuid: string,
  scid: string,
  method: string,
  subpath: string,
  payload: Buffer,
  sourceStatus: number | null
): BackupEntry {
  ensureBackupDir();
  const id = crypto.randomUUID();
  const filename = `${id}.bin`;
  const targetPath = path.resolve(BACKUP_DIR, filename);
  if (!targetPath.startsWith(BACKUP_DIR + path.sep)) {
    throw new Error('Resolved backup path escaped backup directory.');
  }

  const tmpPath = `${targetPath}.tmp`;
  fs.writeFileSync(tmpPath, payload);
  fs.renameSync(tmpPath, targetPath);

  const entry: BackupEntry = {
    id,
    createdAt: new Date().toISOString(),
    xuid,
    scid,
    method,
    subpath: subpath || '(root)',
    sizeBytes: payload.length,
    sha256: sha256Hex(payload),
    sourceStatus,
    filename,
  };

  const entries = readBackupIndex();
  entries.unshift(entry);
  writeBackupIndex(entries.slice(0, 100));
  return entry;
}

export function listBackups(): BackupEntry[] {
  return readBackupIndex();
}

export function resolveBackupFile(backupId: string): { entry: BackupEntry; filePath: string } | null {
  if (!UUID_REGEX.test(backupId)) return null;
  const entries = readBackupIndex();
  const entry = entries.find((e) => e.id === backupId);
  if (!entry) return null;
  const filePath = path.resolve(BACKUP_DIR, path.basename(entry.filename));
  if (!filePath.startsWith(BACKUP_DIR + path.sep) || !fs.existsSync(filePath)) {
    return null;
  }
  return { entry, filePath };
}

export async function acquireOrReleaseLock(
  session: ServerSession,
  action: 'acquire' | 'release',
  params: { xuid: string; scid: string; contractVersion: string; pfn?: string; ifMatch?: string }
): Promise<{ result: StorageResponseResult; lockState: ActiveLockState | null }> {
  const method = action === 'acquire' ? 'PUT' : 'DELETE';
  const result = await executeConnectedStorageRequest(session, {
    method,
    xuid: params.xuid,
    scid: params.scid,
    subpath: 'lock',
    contractVersion: params.contractVersion,
    pfn: params.pfn,
    ifMatch: params.ifMatch,
    contentType: 'application/json',
    bodyBuffer: Buffer.alloc(0),
    skipAutoBackup: true,
  });

  const lockKey = `${params.xuid}:${params.scid.toLowerCase()}`;
  let lockState: ActiveLockState | null = null;

  if (action === 'acquire') {
    if (result.ok) {
      lockState = {
        xuid: params.xuid,
        scid: params.scid.toLowerCase(),
        contractVersion: params.contractVersion,
        pfn: params.pfn ?? '',
        etag: result.etag,
        acquiredAt: new Date().toISOString(),
        lastStatus: result.status,
      };
      session.locks.set(lockKey, lockState);
    } else {
      lockState = {
        xuid: params.xuid,
        scid: params.scid.toLowerCase(),
        contractVersion: params.contractVersion,
        pfn: params.pfn ?? '',
        etag: null,
        acquiredAt: new Date().toISOString(),
        lastStatus: result.status,
        lastError: result.diagnosis,
      };
    }
  } else if (result.ok || result.status === 404) {
    session.locks.delete(lockKey);
    lockState = null;
  }

  return { result, lockState };
}

export async function executeConnectedStorageRequest(
  session: ServerSession,
  params: {
    method: 'GET' | 'PUT' | 'DELETE';
    xuid: string;
    scid: string;
    subpath: string;
    contractVersion: string;
    pfn?: string;
    ifMatch?: string;
    contentType?: string;
    bodyBuffer?: Buffer;
    skipAutoBackup?: boolean;
  }
): Promise<StorageResponseResult> {
  if (!session.xstsToken || !session.uhs) {
    throw new Error('Authenticate and acquire an XSTS token first before calling titlestorage.xboxlive.com.');
  }

  const contractVersion = CONTRACT_REGEX.test(params.contractVersion) ? params.contractVersion : '107';
  const { fullUrl, pathAndQuery, cleanSubpath } = buildConnectedStoragePath(
    params.xuid,
    params.scid,
    params.subpath
  );

  const body = params.bodyBuffer ?? Buffer.alloc(0);
  if (body.length > MAX_UPLOAD_BYTES) {
    throw new Error(`Payload exceeds maximum upload limit (${MAX_UPLOAD_BYTES} bytes).`);
  }

  const authHeader = `XBL3.0 x=${session.uhs};${session.xstsToken}`;
  const sig = signXboxRequest(session.keyPair, params.method, pathAndQuery, authHeader, body);

  // Automatic pre-mutation backup snapshot before any PUT/DELETE
  let backupCreated: BackupEntry | null = null;
  if (!params.skipAutoBackup && (params.method === 'PUT' || params.method === 'DELETE') && cleanSubpath !== 'lock') {
    try {
      const preSig = signXboxRequest(session.keyPair, 'GET', pathAndQuery, authHeader, Buffer.alloc(0));
      const preResp = await fetch(fullUrl, {
        method: 'GET',
        headers: {
          Authorization: authHeader,
          'x-xbl-contract-version': contractVersion,
          ...(params.pfn?.trim() ? { 'x-xbl-pfn': params.pfn.trim() } : {}),
          Signature: preSig.headerValue,
        },
      });
      if (preResp.ok) {
        const existingBuf = Buffer.from(await preResp.arrayBuffer());
        backupCreated = saveBackupSnapshot(
          params.xuid,
          params.scid.toLowerCase(),
          `PRE_${params.method}`,
          cleanSubpath,
          existingBuf,
          preResp.status
        );
      }
    } catch {
      // Do not block diagnostics if pre-read fails; surface real target request result
    }
  }

  const reqHeaders: Record<string, string> = {
    Authorization: authHeader,
    'x-xbl-contract-version': contractVersion,
    Signature: sig.headerValue,
    Accept: 'application/json, application/octet-stream, */*',
  };
  if (params.pfn?.trim()) {
    reqHeaders['x-xbl-pfn'] = params.pfn.trim();
  }
  if (params.ifMatch?.trim()) {
    reqHeaders['If-Match'] = params.ifMatch.trim();
  }
  if (params.method === 'PUT' && params.contentType?.trim()) {
    reqHeaders['Content-Type'] = params.contentType.trim();
  }

  const started = Date.now();
  const resp = await fetch(fullUrl, {
    method: params.method,
    headers: reqHeaders,
    body: params.method === 'PUT' ? new Uint8Array(body) : undefined,
  });
  const durationMs = Date.now() - started;

  const respBuf = Buffer.from(await resp.arrayBuffer());
  const respHeaders: Record<string, string> = {};
  resp.headers.forEach((v, k) => {
    respHeaders[k] = v;
  });

  // Also redact Authorization value in returned diagnostic header summary
  const safeReqHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(reqHeaders)) {
    if (k.toLowerCase() === 'authorization') {
      safeReqHeaders[k] = `XBL3.0 x=${session.uhs.slice(0, 6)}...; [redacted-server-side]`;
    } else if (k.toLowerCase() === 'signature') {
      safeReqHeaders[k] = `${v.slice(0, 28)}... (${v.length} chars)`;
    } else {
      safeReqHeaders[k] = v;
    }
  }

  // Save successful GET downloads to backup vault automatically if non-empty
  if (params.method === 'GET' && resp.ok && respBuf.length > 0 && cleanSubpath !== 'lock') {
    backupCreated = saveBackupSnapshot(
      params.xuid,
      params.scid.toLowerCase(),
      'GET',
      cleanSubpath,
      respBuf,
      resp.status
    );
  }

  const previewBuf = respBuf.subarray(0, MAX_PREVIEW_BYTES);
  const contentType = (resp.headers.get('content-type') ?? '').toLowerCase();
  const looksText =
    contentType.includes('json') ||
    contentType.includes('text') ||
    contentType.includes('xml') ||
    (previewBuf.length > 0 && previewBuf.every((b) => b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126)));

  let bodyTextPreview = looksText ? previewBuf.toString('utf8') : '(Binary payload — inspect Hex view or download snapshot)';
  if (looksText && contentType.includes('json')) {
    try {
      bodyTextPreview = JSON.stringify(JSON.parse(bodyTextPreview), null, 2);
    } catch {
      // keep raw text
    }
  }

  return {
    ok: resp.ok,
    status: resp.status,
    statusText: resp.statusText,
    durationMs,
    url: fullUrl.toString(),
    method: params.method,
    requestHeaders: safeReqHeaders,
    responseHeaders: respHeaders,
    etag: resp.headers.get('etag'),
    bodyBytesLength: respBuf.length,
    bodySha256: sha256Hex(respBuf),
    bodyTextPreview,
    bodyHexPreview: formatHexPreview(respBuf),
    signatureBreakdown: sig,
    backupCreated,
    diagnosis: diagnoseStatus(resp.status, params.method),
  };
}
