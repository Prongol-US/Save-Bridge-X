export interface ActiveLockState {
  scid: string;
  xuid: string;
  contractVersion: string;
  pfn: string;
  etag: string | null;
  acquiredAt: string;
  lastStatus: number;
  lastError?: string;
}

export interface SessionSummary {
  sessionActive: boolean;
  serverClientIdConfigured: boolean;
  deviceId: string;
  publicKeyCreatedAt: string;
  hasMsaToken: boolean;
  hasDeviceToken: boolean;
  hasUserToken: boolean;
  hasXstsToken: boolean;
  xuid: string | null;
  gamertag: string | null;
  relyingParty: string | null;
  xstsExpiresAt: string | null;
  activeLocks: ActiveLockState[];
}

export interface TitleRecord {
  name: string;
  titleId: string;
  titleIdHex: string | null;
  scid: string | null;
  pfn: string | null;
  devices: string[];
  lastTimePlayed: string | null;
  displayImage: string | null;
}

export interface SignatureBreakdown {
  headerValue: string;
  policyHex: string;
  filetime: string;
  filetimeHex: string;
  method: string;
  pathAndQuery: string;
  authHeaderLength: number;
  bodyLength: number;
  bodySha256: string;
  payloadByteLength: number;
  rawSignatureBase64: string;
  deviceId: string;
  publicKeyX: string;
  publicKeyY: string;
}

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

export interface StorageResult {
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

// Held strictly in React/JS memory — never persisted to localStorage or sessionStorage
let inMemorySessionToken: string | null = null;

async function apiFetch<T>(url: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (inMemorySessionToken) {
    headers.set('Authorization', `Bearer ${inMemorySessionToken}`);
  }
  const resp = await fetch(url, { ...options, headers });
  const text = await resp.text();
  let json: Record<string, unknown> = {};
  try {
    json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    throw new Error(`Unexpected response from server (${resp.status}).`);
  }
  if (!resp.ok) {
    throw new Error(String(json.error || `Request failed (${resp.status})`));
  }
  return json as T;
}

export async function initSession(): Promise<SessionSummary> {
  const data = await apiFetch<{ sessionToken: string; summary: SessionSummary }>('/api/session/init', {
    method: 'POST',
  });
  inMemorySessionToken = data.sessionToken;
  return data.summary;
}

export async function logoutSession(): Promise<void> {
  if (inMemorySessionToken) {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      // ignore if already expired
    }
    inMemorySessionToken = null;
  }
}

export async function startDeviceCode(): Promise<{
  userCode: string;
  verificationUri: string;
  expiresIn: number;
  interval: number;
  message: string;
}> {
  return apiFetch('/api/auth/device-code', { method: 'POST' });
}

export async function pollDeviceCode(): Promise<{
  status: 'pending' | 'slow_down' | 'authorized' | 'error';
  message?: string;
  summary: SessionSummary;
}> {
  return apiFetch('/api/auth/device-poll', { method: 'POST' });
}

export async function exchangeXsts(params: {
  relyingParty: string;
  sandboxId: string;
  rpsPrefix: 't=' | 'd=';
}): Promise<{
  exchange: {
    relyingParty: string;
    xuid: string;
    gamertag: string | null;
    uhsPreview: string;
    expiresAt: string | null;
    usedDeviceToken: boolean;
  };
  summary: SessionSummary;
}> {
  return apiFetch('/api/auth/xsts', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export async function fetchTitles(): Promise<TitleRecord[]> {
  const data = await apiFetch<{ titles: TitleRecord[] }>('/api/titles');
  return data.titles;
}

export async function previewSignature(params: {
  method: 'GET' | 'PUT' | 'DELETE';
  xuid: string;
  scid: string;
  subpath: string;
  bodyBase64?: string;
}): Promise<{
  targetUrl: string;
  pathAndQuery: string;
  signedWithActiveXsts: boolean;
  breakdown: SignatureBreakdown;
}> {
  return apiFetch('/api/storage/sign-preview', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export async function acquireLock(params: {
  xuid: string;
  scid: string;
  contractVersion: string;
  pfn: string;
  ifMatch?: string;
}): Promise<{ result: StorageResult; lockState: ActiveLockState | null; summary: SessionSummary }> {
  return apiFetch('/api/storage/lock', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export async function releaseLock(params: {
  xuid: string;
  scid: string;
  contractVersion: string;
  pfn: string;
  ifMatch?: string;
}): Promise<{ result: StorageResult; lockState: ActiveLockState | null; summary: SessionSummary }> {
  return apiFetch('/api/storage/lock', {
    method: 'DELETE',
    body: JSON.stringify(params),
  });
}

export async function sendStorageRequest(params: {
  method: 'GET' | 'PUT' | 'DELETE';
  xuid: string;
  scid: string;
  subpath: string;
  contractVersion: string;
  pfn: string;
  ifMatch?: string;
  contentType?: string;
  bodyBase64?: string;
}): Promise<{ result: StorageResult; summary: SessionSummary }> {
  return apiFetch('/api/storage/request', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export async function fetchBackups(): Promise<BackupEntry[]> {
  const data = await apiFetch<{ backups: BackupEntry[] }>('/api/backups');
  return data.backups;
}

export async function downloadBackupBlob(backup: BackupEntry): Promise<void> {
  if (!inMemorySessionToken) throw new Error('Session unavailable.');
  const resp = await fetch(`/api/backups/${encodeURIComponent(backup.id)}/download`, {
    headers: { Authorization: `Bearer ${inMemorySessionToken}` },
  });
  if (!resp.ok) throw new Error(`Download failed (${resp.status}).`);
  const blob = await resp.blob();
  const objUrl = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = objUrl;
  a.download = `${backup.scid}_${backup.id}.bin`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(objUrl);
}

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

export interface BatchPullResult {
  name: string;
  scid: string;
  pfn: string;
  report?: AutoPullReport;
  error?: string;
}

export async function autoPullSaves(params: {
  xuid: string;
  scid: string;
  pfn?: string;
  contractVersion?: string;
}): Promise<{ report: AutoPullReport; summary: SessionSummary }> {
  return apiFetch('/api/storage/auto-pull', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export async function autoPullBatch(params: {
  xuid: string;
  contractVersion?: string;
  targets?: Array<{ name: string; scid: string; pfn: string }>;
  maxTitles?: number;
}): Promise<{
  results: BatchPullResult[];
  totalFiles: number;
  totalBytes: number;
  summary: SessionSummary;
}> {
  return apiFetch('/api/storage/auto-pull-batch', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export async function downloadBackupBundleZip(backupIds: string[], label: string): Promise<void> {
  if (!inMemorySessionToken) throw new Error('Session unavailable.');
  const resp = await fetch('/api/backups/bundle', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${inMemorySessionToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ backupIds, label }),
  });
  if (!resp.ok) {
    let errMsg = `Bundle download failed (${resp.status}).`;
    try {
      const json = (await resp.json()) as { error?: string };
      if (json.error) errMsg = json.error;
    } catch {
      // ignore parse failure
    }
    throw new Error(errMsg);
  }
  const safeLabel = label.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 64) || 'xbox-saves';
  const blob = await resp.blob();
  const objUrl = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = objUrl;
  a.download = `${safeLabel}.zip`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(objUrl);
}

export interface WindowsXboxStatus {
  isWindows: boolean;
  osSummary: string;
  xboxAppInstalled: boolean;
  xboxAppVersion: string | null;
  gamingServicesInstalled: boolean;
  gamingServicesVersion: string | null;
  gamingServicesRunning: boolean;
  wamAvailable: boolean;
  localWgsCount: number;
  localWgsPackages: Array<{
    packageFamilyName: string;
    wgsDir: string;
    hasContainersIndex: boolean;
    totalBytes: number;
    userDirCount: number;
  }>;
  message: string;
}

export async function fetchWindowsXboxStatus(): Promise<WindowsXboxStatus> {
  return apiFetch('/api/windows/xbox-status');
}

export async function linkWindowsXboxApp(params: {
  relyingParty?: string;
  sandboxId?: string;
  rpsPrefix?: 'd=' | 't=';
}): Promise<{
  account: string | null;
  exchange: {
    relyingParty: string;
    xuid: string;
    gamertag: string | null;
    uhsPreview: string;
    expiresAt: string | null;
    usedDeviceToken: boolean;
  };
  summary: SessionSummary;
}> {
  return apiFetch('/api/auth/windows-wam', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export async function importXblHeader(params: {
  authHeader: string;
  xuid?: string;
}): Promise<{
  imported: {
    xuid: string | null;
    gamertag: string | null;
    uhsPreview: string;
    profileLookupOk: boolean;
    warning?: string;
  };
  summary: SessionSummary;
}> {
  return apiFetch('/api/auth/import-xbl', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export type CipherMode = 'none' | 'aes-gcm' | 'aes-cbc';

export interface SaveKeyStatus {
  loaded: boolean;
  label: string | null;
  source: 'manual' | 'github' | null;
  bits: number | null;
  fingerprint: string | null;
  loadedAt: string | null;
  sourceHost: string | null;
}

export interface UnpackResult {
  originalFormat: string;
  detectedFormat: string;
  wasDecompressed: boolean;
  wasDecrypted: boolean;
  sizeBytes: number;
  sha256: string;
  isEditableText: boolean;
  textPreview: string;
  dataBase64: string;
  notes: string[];
  subpath: string;
}

export interface RepackResult {
  dataBase64: string;
  sizeBytes: number;
  sha256: string;
  ivHex: string | null;
  authTagHex: string | null;
  notes: string[];
}

export interface AutoPushStep {
  step: 'pre_backup' | 'acquire_lock' | 'upload_put' | 'release_lock';
  status: number | null;
  ok: boolean;
  detail: string;
}

export interface AutoPushReport {
  xuid: string;
  scid: string;
  subpath: string;
  payloadBytes: number;
  payloadSha256: string;
  preBackupId: string | null;
  preBackupSha256: string | null;
  lockAcquired: boolean;
  lockReleased: boolean;
  etag: string | null;
  uploadStatus: number | null;
  ok: boolean;
  summaryMessage: string;
  steps: AutoPushStep[];
}

export async function fetchSaveKeyStatus(): Promise<SaveKeyStatus> {
  return apiFetch('/api/keys/status');
}

export async function importSaveKey(params: { label: string; keyMaterial: string }): Promise<SaveKeyStatus> {
  return apiFetch('/api/keys/import', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export async function fetchSaveKeyFromGitHub(params: { url: string; label?: string }): Promise<SaveKeyStatus> {
  return apiFetch('/api/keys/fetch', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export async function clearSaveKey(): Promise<SaveKeyStatus> {
  return apiFetch('/api/keys', { method: 'DELETE' });
}

export async function unpackSavePayload(params: {
  backupId?: string;
  dataBase64?: string;
  decryptMode?: CipherMode;
  ivHex?: string;
}): Promise<UnpackResult> {
  return apiFetch('/api/packer/unpack', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export async function repackSavePayload(params: {
  textPayload?: string;
  dataBase64?: string;
  compressGzip?: boolean;
  encryptMode?: CipherMode;
  ivHex?: string;
}): Promise<RepackResult> {
  return apiFetch('/api/packer/repack', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export async function autoPushSave(params: {
  xuid: string;
  scid: string;
  subpath: string;
  pfn?: string;
  contractVersion?: string;
  ifMatch?: string;
  contentType?: string;
  textPayload?: string;
  dataBase64?: string;
  compressGzip?: boolean;
  encryptMode?: CipherMode;
  ivHex?: string;
  confirmWrite: boolean;
}): Promise<{ report: AutoPushReport; packNotes: string[]; summary: SessionSummary }> {
  return apiFetch('/api/storage/auto-push', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}



