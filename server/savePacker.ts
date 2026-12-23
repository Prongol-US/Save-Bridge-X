import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { sha256Hex } from './xboxCrypto.ts';

export interface SaveKeyRecord {
  label: string;
  source: 'manual' | 'github';
  keyBytes: Buffer;
  bits: number;
  fingerprint: string;
  loadedAt: string;
  sourceHost: string | null;
}

export interface PublicSaveKeyStatus {
  loaded: boolean;
  label: string | null;
  source: 'manual' | 'github' | null;
  bits: number | null;
  fingerprint: string | null;
  loadedAt: string | null;
  sourceHost: string | null;
}

const MAX_KEY_FETCH_BYTES = 256 * 1024;
const MAX_DECOMPRESS_BYTES = 32 * 1024 * 1024;
const ALLOWED_KEY_HOSTS = new Set([
  'raw.githubusercontent.com',
  'github.com',
  'api.github.com',
]);

// Key material stays strictly in server memory keyed by session ID (never written to disk)
const sessionKeys = new Map<string, SaveKeyRecord>();

export function assertAllowedKeyUrl(rawUrl: string): URL {
  const parsed = new URL(rawUrl.trim());
  if (parsed.protocol !== 'https:') {
    throw new Error('Only HTTPS key URLs are permitted.');
  }
  const host = parsed.hostname.toLowerCase();
  if (!ALLOWED_KEY_HOSTS.has(host)) {
    throw new Error(
      `Key fetch host "${host}" is not allowed. Use raw.githubusercontent.com, github.com, or api.github.com.`
    );
  }
  return parsed;
}

export function normalizeKeyBytes(raw: string | Buffer): Buffer {
  if (Buffer.isBuffer(raw)) {
    if (![16, 24, 32].includes(raw.length)) {
      throw new Error(`Key must be 16, 24, or 32 bytes (got ${raw.length} bytes).`);
    }
    return raw;
  }

  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Key material is empty.');
  }

  // Handle JSON wrapper like { "key": "..." } or { "saveKey": "..." }
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      const candidate =
        (typeof parsed.key === 'string' && parsed.key) ||
        (typeof parsed.saveKey === 'string' && parsed.saveKey) ||
        (typeof parsed.hex === 'string' && parsed.hex) ||
        (typeof parsed.base64 === 'string' && parsed.base64) ||
        '';
      if (candidate) {
        return normalizeKeyBytes(candidate);
      }
    } catch {
      // fall through to hex/base64 parsing
    }
  }

  const cleanHex = trimmed.replace(/^0x/i, '').replace(/[\s:-]/g, '');
  if (/^[0-9a-fA-F]+$/.test(cleanHex) && [32, 48, 64].includes(cleanHex.length)) {
    return Buffer.from(cleanHex, 'hex');
  }

  const b64Buf = Buffer.from(trimmed, 'base64');
  if ([16, 24, 32].includes(b64Buf.length)) {
    return b64Buf;
  }

  throw new Error('Key must be a 128/192/256-bit value encoded as hex (32/48/64 hex chars) or Base64.');
}

function toPublicKeyStatus(rec: SaveKeyRecord | undefined): PublicSaveKeyStatus {
  if (!rec) {
    return {
      loaded: false,
      label: null,
      source: null,
      bits: null,
      fingerprint: null,
      loadedAt: null,
      sourceHost: null,
    };
  }
  return {
    loaded: true,
    label: rec.label,
    source: rec.source,
    bits: rec.bits,
    fingerprint: rec.fingerprint,
    loadedAt: rec.loadedAt,
    sourceHost: rec.sourceHost,
  };
}

export function getSaveKeyStatus(sessionId: string): PublicSaveKeyStatus {
  return toPublicKeyStatus(sessionKeys.get(sessionId));
}

export function getSaveKeyRecord(sessionId: string): SaveKeyRecord | undefined {
  return sessionKeys.get(sessionId);
}

export function importSaveKey(
  sessionId: string,
  label: string,
  keyMaterial: string | Buffer,
  source: 'manual' | 'github' = 'manual',
  sourceHost: string | null = null
): PublicSaveKeyStatus {
  const keyBytes = normalizeKeyBytes(keyMaterial);
  const rec: SaveKeyRecord = {
    label: label.trim().slice(0, 64) || 'custom-key',
    source,
    keyBytes,
    bits: keyBytes.length * 8,
    fingerprint: sha256Hex(keyBytes).slice(0, 16),
    loadedAt: new Date().toISOString(),
    sourceHost,
  };
  sessionKeys.set(sessionId, rec);
  return toPublicKeyStatus(rec);
}

export function clearSaveKey(sessionId: string): PublicSaveKeyStatus {
  sessionKeys.delete(sessionId);
  return toPublicKeyStatus(undefined);
}

export async function fetchSaveKeyFromGitHub(
  sessionId: string,
  rawUrl: string,
  label?: string
): Promise<PublicSaveKeyStatus> {
  const parsedUrl = assertAllowedKeyUrl(rawUrl);
  const resp = await fetch(parsedUrl, {
    method: 'GET',
    redirect: 'manual',
    headers: { Accept: 'application/json, text/plain, application/octet-stream' },
  });

  if (resp.status >= 300 && resp.status < 400) {
    const loc = resp.headers.get('location');
    if (!loc) throw new Error('Key source returned a redirect without Location header.');
    const nextUrl = assertAllowedKeyUrl(new URL(loc, parsedUrl).toString());
    const redirectedResp = await fetch(nextUrl, { method: 'GET', redirect: 'error' });
    if (!redirectedResp.ok) {
      throw new Error(`Key fetch failed after redirect (HTTP ${redirectedResp.status}).`);
    }
    const buf = Buffer.from(await redirectedResp.arrayBuffer());
    if (buf.length > MAX_KEY_FETCH_BYTES) {
      throw new Error('Fetched key file exceeds 256 KB limit.');
    }
    const text = buf.toString('utf8').trim();
    const material = [16, 24, 32].includes(buf.length) ? buf : text;
    return importSaveKey(sessionId, label || nextUrl.pathname.split('/').pop() || 'github-key', material, 'github', nextUrl.hostname);
  }

  if (!resp.ok) {
    throw new Error(`Key fetch failed (HTTP ${resp.status}). Verify the GitHub URL is public and valid.`);
  }

  const buf = Buffer.from(await resp.arrayBuffer());
  if (buf.length === 0 || buf.length > MAX_KEY_FETCH_BYTES) {
    throw new Error('Fetched key file is empty or exceeds the 256 KB limit.');
  }

  const text = buf.toString('utf8').trim();
  const material = [16, 24, 32].includes(buf.length) ? buf : text;
  const fallbackLabel = parsedUrl.pathname.split('/').pop() || 'github-key';
  return importSaveKey(sessionId, label || fallbackLabel, material, 'github', parsedUrl.hostname);
}

export type CipherMode = 'none' | 'aes-gcm' | 'aes-cbc';

export function detectBlobFormat(buf: Buffer): 'zip' | 'gzip' | 'json' | 'xml' | 'binary' | 'empty' {
  if (buf.length === 0) return 'empty';
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && (buf[2] === 0x03 || buf[2] === 0x05)) {
    return 'zip';
  }
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    return 'gzip';
  }
  const head = buf.subarray(0, 64).toString('utf8').trimStart();
  if (head.startsWith('{') || head.startsWith('[')) return 'json';
  if (head.startsWith('<')) return 'xml';
  return 'binary';
}

function cipherName(mode: CipherMode, bits: number): string {
  if (mode === 'aes-gcm') return `aes-${bits}-gcm`;
  if (mode === 'aes-cbc') return `aes-${bits}-cbc`;
  return 'none';
}

function looksEditableUtf8(buf: Buffer): boolean {
  if (buf.length === 0) return true;
  if (buf.length > 2 * 1024 * 1024) return false;
  const sample = buf.subarray(0, Math.min(buf.length, 4096));
  let printable = 0;
  for (const b of sample) {
    if (b === 0) return false;
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126)) printable += 1;
  }
  return printable / sample.length >= 0.85;
}

export function unpackSaveBlob(
  input: Buffer,
  options: {
    decryptMode?: CipherMode;
    ivHex?: string;
    keyRecord?: SaveKeyRecord;
  } = {}
): {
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
} {
  let working = Buffer.from(input);
  const originalFormat = detectBlobFormat(working);
  const notes: string[] = [];
  let wasDecrypted = false;
  let wasDecompressed = false;

  const decryptMode = options.decryptMode ?? 'none';
  if (decryptMode !== 'none') {
    const keyRec = options.keyRecord;
    if (!keyRec) {
      throw new Error('Load a save key first (manual paste or GitHub fetch) before decrypting.');
    }
    const algo = cipherName(decryptMode, keyRec.bits);
    if (decryptMode === 'aes-gcm') {
      // Layout: [12-byte IV][ciphertext][16-byte tag] (or explicit ivHex with [ciphertext][16-byte tag])
      const explicitIv = options.ivHex?.trim() ? Buffer.from(options.ivHex.trim(), 'hex') : null;
      const iv = explicitIv ?? working.subarray(0, 12);
      const rest = explicitIv ? working : working.subarray(12);
      if (iv.length !== 12 || rest.length < 16) {
        throw new Error('AES-GCM input is too short (expected 12-byte IV + ciphertext + 16-byte tag).');
      }
      const ciphertext = rest.subarray(0, rest.length - 16);
      const tag = rest.subarray(rest.length - 16);
      const decipher = crypto.createDecipheriv(algo, keyRec.keyBytes, iv) as crypto.DecipherGCM;
      decipher.setAuthTag(tag);
      working = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      wasDecrypted = true;
      notes.push(`Decrypted with ${algo.toUpperCase()} (key ${keyRec.fingerprint}).`);
    } else if (decryptMode === 'aes-cbc') {
      // Layout: [16-byte IV][ciphertext] (or explicit ivHex)
      const explicitIv = options.ivHex?.trim() ? Buffer.from(options.ivHex.trim(), 'hex') : null;
      const iv = explicitIv ?? working.subarray(0, 16);
      const ciphertext = explicitIv ? working : working.subarray(16);
      if (iv.length !== 16 || ciphertext.length === 0 || ciphertext.length % 16 !== 0) {
        throw new Error('AES-CBC input must have a 16-byte IV and block-aligned ciphertext.');
      }
      const decipher = crypto.createDecipheriv(algo, keyRec.keyBytes, iv);
      working = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      wasDecrypted = true;
      notes.push(`Decrypted with ${algo.toUpperCase()} (key ${keyRec.fingerprint}).`);
    }
  }

  if (detectBlobFormat(working) === 'gzip') {
    working = zlib.gunzipSync(working, { maxOutputLength: MAX_DECOMPRESS_BYTES });
    wasDecompressed = true;
    notes.push('Decompressed GZIP container automatically.');
  }

  const detectedFormat = detectBlobFormat(working);
  const editable = looksEditableUtf8(working);
  let textPreview = editable
    ? working.toString('utf8')
    : '(Binary payload — download to edit externally or upload a modified .bin file.)';
  if (editable && detectedFormat === 'json') {
    try {
      textPreview = JSON.stringify(JSON.parse(textPreview), null, 2);
    } catch {
      // leave raw text
    }
  }

  return {
    originalFormat,
    detectedFormat,
    wasDecompressed,
    wasDecrypted,
    sizeBytes: working.length,
    sha256: sha256Hex(working),
    isEditableText: editable,
    textPreview,
    dataBase64: working.toString('base64'),
    notes,
  };
}

export function repackSaveBlob(
  input: Buffer,
  options: {
    compressGzip?: boolean;
    encryptMode?: CipherMode;
    ivHex?: string;
    keyRecord?: SaveKeyRecord;
  } = {}
): {
  payload: Buffer;
  sizeBytes: number;
  sha256: string;
  ivHex: string | null;
  authTagHex: string | null;
  notes: string[];
} {
  let working = Buffer.from(input);
  const notes: string[] = [];
  let ivHex: string | null = null;
  let authTagHex: string | null = null;

  if (options.compressGzip) {
    working = zlib.gzipSync(working);
    notes.push('Compressed payload with GZIP.');
  }

  const encryptMode = options.encryptMode ?? 'none';
  if (encryptMode !== 'none') {
    const keyRec = options.keyRecord;
    if (!keyRec) {
      throw new Error('Load a save key first before encrypting.');
    }
    const algo = cipherName(encryptMode, keyRec.bits);
    if (encryptMode === 'aes-gcm') {
      const iv = options.ivHex?.trim()
        ? Buffer.from(options.ivHex.trim(), 'hex')
        : crypto.randomBytes(12);
      if (iv.length !== 12) {
        throw new Error('AES-GCM IV must be 12 bytes (24 hex chars).');
      }
      const cipher = crypto.createCipheriv(algo, keyRec.keyBytes, iv) as crypto.CipherGCM;
      const encrypted = Buffer.concat([cipher.update(working), cipher.final()]);
      const tag = cipher.getAuthTag();
      working = Buffer.concat([iv, encrypted, tag]);
      ivHex = iv.toString('hex');
      authTagHex = tag.toString('hex');
      notes.push(`Encrypted with ${algo.toUpperCase()} (key ${keyRec.fingerprint}).`);
    } else if (encryptMode === 'aes-cbc') {
      const iv = options.ivHex?.trim()
        ? Buffer.from(options.ivHex.trim(), 'hex')
        : crypto.randomBytes(16);
      if (iv.length !== 16) {
        throw new Error('AES-CBC IV must be 16 bytes (32 hex chars).');
      }
      const cipher = crypto.createCipheriv(algo, keyRec.keyBytes, iv);
      const encrypted = Buffer.concat([cipher.update(working), cipher.final()]);
      working = Buffer.concat([iv, encrypted]);
      ivHex = iv.toString('hex');
      notes.push(`Encrypted with ${algo.toUpperCase()} (key ${keyRec.fingerprint}).`);
    }
  }

  return {
    payload: working,
    sizeBytes: working.length,
    sha256: sha256Hex(working),
    ivHex,
    authTagHex,
    notes,
  };
}
