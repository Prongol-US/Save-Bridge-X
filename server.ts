import 'dotenv/config';
import express, { Request, Response, NextFunction } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import {
  createSession,
  destroySession,
  exchangeXboxTokens,
  fetchTitleHistory,
  getSession,
  importXblAuthHeader,
  pollDeviceCodeFlow,
  ServerSession,
  startDeviceCodeFlow,
  toPublicSummary,
} from './server/xboxAuth.ts';
import {
  acquireOrReleaseLock,
  buildConnectedStoragePath,
  executeConnectedStorageRequest,
  listBackups,
  resolveBackupFile,
} from './server/connectedStorage.ts';
import { autoPullCloudSaves, autoPushCloudSave } from './server/autoPull.ts';
import {
  CipherMode,
  clearSaveKey,
  fetchSaveKeyFromGitHub,
  getSaveKeyRecord,
  getSaveKeyStatus,
  importSaveKey,
  repackSaveBlob,
  unpackSaveBlob,
} from './server/savePacker.ts';
import { buildStoreZip } from './server/zipBuilder.ts';
import { signXboxRequest } from './server/xboxCrypto.ts';

declare module 'express-serve-static-core' {
  interface Request {
    xboxSession?: ServerSession;
  }
}

const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

function extractBearerToken(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  const token = header.slice('Bearer '.length).trim();
  return /^[a-f0-9]{64}$/.test(token) ? token : null;
}

function requireSession(req: Request, res: Response, next: NextFunction): void {
  const token = extractBearerToken(req);
  const session = getSession(token);
  if (!session) {
    res.status(401).json({ error: 'Session missing or expired. Initialize a session first.' });
    return;
  }
  req.xboxSession = session;
  next();
}

async function startServer(): Promise<void> {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '24mb' }));

  // Create or resume a server-side session holding ephemeral ECDSA keys and tokens strictly in memory
  app.post('/api/session/init', (_req: Request, res: Response) => {
    const session = createSession();
    res.json({
      sessionToken: session.id,
      summary: toPublicSummary(session),
    });
  });

  app.get('/api/session/status', requireSession, (req: Request, res: Response) => {
    res.json(toPublicSummary(req.xboxSession!));
  });

  app.post('/api/auth/logout', requireSession, (req: Request, res: Response) => {
    clearSaveKey(req.xboxSession!.id);
    destroySession(req.xboxSession!.id);
    res.json({ ok: true });
  });

  app.post('/api/auth/device-code', requireSession, async (req: Request, res: Response) => {
    try {
      const data = await startDeviceCodeFlow(req.xboxSession!);
      res.json(data);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Device code initialization failed.' });
    }
  });

  app.post('/api/auth/device-poll', requireSession, async (req: Request, res: Response) => {
    try {
      const result = await pollDeviceCodeFlow(req.xboxSession!);
      res.json({
        ...result,
        summary: toPublicSummary(req.xboxSession!),
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Polling failed.' });
    }
  });

  app.post('/api/auth/xsts', requireSession, async (req: Request, res: Response) => {
    try {
      const relyingParty = typeof req.body?.relyingParty === 'string' ? req.body.relyingParty : 'http://xboxlive.com';
      const sandboxId = typeof req.body?.sandboxId === 'string' ? req.body.sandboxId : 'RETAIL';
      const rpsPrefix = req.body?.rpsPrefix === 't=' ? 't=' : 'd=';
      const exchange = await exchangeXboxTokens(req.xboxSession!, relyingParty, sandboxId, rpsPrefix);
      res.json({
        exchange,
        summary: toPublicSummary(req.xboxSession!),
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'XSTS exchange failed.' });
    }
  });

  app.get('/api/windows/xbox-status', requireSession, (_req: Request, res: Response) => {
    const isWindows = process.platform === 'win32';
    res.json({
      isWindows,
      osSummary: `${process.platform} (${process.arch})`,
      xboxAppInstalled: false,
      xboxAppVersion: null,
      gamingServicesInstalled: false,
      gamingServicesVersion: null,
      gamingServicesRunning: false,
      wamAvailable: false,
      localWgsCount: 0,
      localWgsPackages: [],
      message: isWindows
        ? 'Run save-bridge-x/start.bat for native Windows Xbox app and Web Account Manager (WAM) detection.'
        : 'This web preview runs on a Linux server. Launch save-bridge-x/start.bat on a Windows 10/11 PC to link directly to your signed-in Xbox app via Windows Web Account Manager, or import an XBL3.0 header below.',
    });
  });

  app.post('/api/auth/windows-wam', requireSession, (_req: Request, res: Response) => {
    res.status(400).json({
      error:
        'Direct Windows Xbox App linking (WAM) runs only inside save-bridge-x/start.bat on a Windows 10/11 PC. Here in the cloud web preview, use Import XBL3.0 Header or Microsoft Device Code.',
    });
  });

  app.post('/api/auth/import-xbl', requireSession, async (req: Request, res: Response) => {
    try {
      const authHeader = typeof req.body?.authHeader === 'string' ? req.body.authHeader : '';
      const optionalXuid = typeof req.body?.xuid === 'string' ? req.body.xuid : undefined;
      const result = await importXblAuthHeader(req.xboxSession!, authHeader, optionalXuid);
      res.json({
        imported: result,
        summary: toPublicSummary(req.xboxSession!),
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to import XBL3.0 header.' });
    }
  });

  app.get('/api/titles', requireSession, async (req: Request, res: Response) => {
    try {
      const titles = await fetchTitleHistory(req.xboxSession!);
      res.json({ titles });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to load Title Hub history.' });
    }
  });

  // Live ECDSA P-256 Proof-of-Possession signature preview (works even before Microsoft sign-in)
  app.post('/api/storage/sign-preview', requireSession, (req: Request, res: Response) => {
    try {
      const method = req.body?.method === 'PUT' || req.body?.method === 'DELETE' ? req.body.method : 'GET';
      const xuid = typeof req.body?.xuid === 'string' ? req.body.xuid.trim() : '';
      const scid = typeof req.body?.scid === 'string' ? req.body.scid.trim() : '';
      const subpath = typeof req.body?.subpath === 'string' ? req.body.subpath : '';
      const bodyBase64 = typeof req.body?.bodyBase64 === 'string' ? req.body.bodyBase64 : '';

      const { fullUrl, pathAndQuery } = buildConnectedStoragePath(xuid, scid, subpath);
      const bodyBuf = bodyBase64 ? Buffer.from(bodyBase64, 'base64') : Buffer.alloc(0);

      const session = req.xboxSession!;
      const authPreview = session.xstsToken && session.uhs ? `XBL3.0 x=${session.uhs};${session.xstsToken}` : '';
      const breakdown = signXboxRequest(session.keyPair, method, pathAndQuery, authPreview, bodyBuf);

      res.json({
        targetUrl: fullUrl.toString(),
        pathAndQuery,
        signedWithActiveXsts: Boolean(authPreview),
        breakdown,
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Signature preview failed.' });
    }
  });

  app.post('/api/storage/lock', requireSession, async (req: Request, res: Response) => {
    try {
      const xuid = typeof req.body?.xuid === 'string' ? req.body.xuid.trim() : '';
      const scid = typeof req.body?.scid === 'string' ? req.body.scid.trim() : '';
      const contractVersion = typeof req.body?.contractVersion === 'string' ? req.body.contractVersion.trim() : '107';
      const pfn = typeof req.body?.pfn === 'string' ? req.body.pfn.trim() : '';
      const ifMatch = typeof req.body?.ifMatch === 'string' ? req.body.ifMatch.trim() : undefined;

      const out = await acquireOrReleaseLock(req.xboxSession!, 'acquire', {
        xuid,
        scid,
        contractVersion,
        pfn,
        ifMatch,
      });
      res.json({ ...out, summary: toPublicSummary(req.xboxSession!) });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Lock request failed.' });
    }
  });

  app.delete('/api/storage/lock', requireSession, async (req: Request, res: Response) => {
    try {
      const xuid = typeof req.body?.xuid === 'string' ? req.body.xuid.trim() : '';
      const scid = typeof req.body?.scid === 'string' ? req.body.scid.trim() : '';
      const contractVersion = typeof req.body?.contractVersion === 'string' ? req.body.contractVersion.trim() : '107';
      const pfn = typeof req.body?.pfn === 'string' ? req.body.pfn.trim() : '';
      const ifMatch = typeof req.body?.ifMatch === 'string' ? req.body.ifMatch.trim() : undefined;

      const out = await acquireOrReleaseLock(req.xboxSession!, 'release', {
        xuid,
        scid,
        contractVersion,
        pfn,
        ifMatch,
      });
      res.json({ ...out, summary: toPublicSummary(req.xboxSession!) });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unlock request failed.' });
    }
  });

  app.post('/api/storage/request', requireSession, async (req: Request, res: Response) => {
    try {
      const methodRaw = String(req.body?.method || 'GET').toUpperCase();
      if (methodRaw !== 'GET' && methodRaw !== 'PUT' && methodRaw !== 'DELETE') {
        res.status(400).json({ error: 'Only GET, PUT, and DELETE methods are permitted.' });
        return;
      }

      const xuid = typeof req.body?.xuid === 'string' ? req.body.xuid.trim() : '';
      const scid = typeof req.body?.scid === 'string' ? req.body.scid.trim() : '';
      const subpath = typeof req.body?.subpath === 'string' ? req.body.subpath : '';
      const contractVersion = typeof req.body?.contractVersion === 'string' ? req.body.contractVersion.trim() : '107';
      const pfn = typeof req.body?.pfn === 'string' ? req.body.pfn.trim() : '';
      const ifMatch = typeof req.body?.ifMatch === 'string' ? req.body.ifMatch.trim() : '';
      const contentType = typeof req.body?.contentType === 'string' ? req.body.contentType.trim() : 'application/octet-stream';
      const bodyBase64 = typeof req.body?.bodyBase64 === 'string' ? req.body.bodyBase64 : '';
      const bodyBuffer = bodyBase64 ? Buffer.from(bodyBase64, 'base64') : Buffer.alloc(0);

      const result = await executeConnectedStorageRequest(req.xboxSession!, {
        method: methodRaw,
        xuid,
        scid,
        subpath,
        contractVersion,
        pfn,
        ifMatch,
        contentType,
        bodyBuffer,
      });

      res.json({
        result,
        summary: toPublicSummary(req.xboxSession!),
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Connected Storage request failed.' });
    }
  });

  app.get('/api/backups', requireSession, (_req: Request, res: Response) => {
    res.json({ backups: listBackups() });
  });

  app.get('/api/backups/:id/download', requireSession, (req: Request, res: Response) => {
    const resolved = resolveBackupFile(String(req.params.id || ''));
    if (!resolved) {
      res.status(404).json({ error: 'Backup snapshot not found.' });
      return;
    }
    const safeName = `${resolved.entry.scid}_${resolved.entry.id}.bin`.replace(/[^a-zA-Z0-9._-]/g, '_');
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${safeName}"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.sendFile(resolved.filePath);
  });

  app.post('/api/storage/auto-pull', requireSession, async (req: Request, res: Response) => {
    try {
      const xuid = typeof req.body?.xuid === 'string' ? req.body.xuid.trim() : '';
      const scid = typeof req.body?.scid === 'string' ? req.body.scid.trim() : '';
      const pfn = typeof req.body?.pfn === 'string' ? req.body.pfn.trim() : '';
      const contractVersion =
        typeof req.body?.contractVersion === 'string' ? req.body.contractVersion.trim() : '107';

      const report = await autoPullCloudSaves(req.xboxSession!, {
        xuid,
        scid,
        pfn,
        contractVersion,
      });
      res.json({
        report,
        summary: toPublicSummary(req.xboxSession!),
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Auto-pull request failed.' });
    }
  });

  app.post('/api/storage/auto-pull-batch', requireSession, async (req: Request, res: Response) => {
    try {
      const session = req.xboxSession!;
      const xuid = typeof req.body?.xuid === 'string' ? req.body.xuid.trim() : session.xuid || '';
      const contractVersion =
        typeof req.body?.contractVersion === 'string' ? req.body.contractVersion.trim() : '107';
      const maxTitlesRaw = Number(req.body?.maxTitles ?? 10);
      const maxTitles = Number.isFinite(maxTitlesRaw) ? Math.min(Math.max(1, Math.floor(maxTitlesRaw)), 15) : 10;

      let targets: Array<{ name: string; scid: string; pfn: string }> = [];
      if (Array.isArray(req.body?.targets) && req.body.targets.length > 0) {
        targets = req.body.targets
          .filter((t: unknown): t is Record<string, unknown> => Boolean(t && typeof t === 'object'))
          .map((t: Record<string, unknown>) => ({
            name: typeof t.name === 'string' ? t.name.trim().slice(0, 140) : 'Untitled',
            scid: typeof t.scid === 'string' ? t.scid.trim() : '',
            pfn: typeof t.pfn === 'string' ? t.pfn.trim() : '',
          }))
          .filter((t: { scid: string }) => t.scid.length > 0)
          .slice(0, maxTitles);
      } else {
        const titles = await fetchTitleHistory(session);
        targets = titles
          .filter((t) => Boolean(t.scid))
          .slice(0, maxTitles)
          .map((t) => ({
            name: t.name,
            scid: t.scid!,
            pfn: t.pfn ?? '',
          }));
      }

      if (targets.length === 0) {
        res.status(400).json({ error: 'No titles with valid SCIDs were found to pull.' });
        return;
      }

      const results: Array<{
        name: string;
        scid: string;
        pfn: string;
        report?: Awaited<ReturnType<typeof autoPullCloudSaves>>;
        error?: string;
      }> = [];
      let totalFiles = 0;
      let totalBytes = 0;

      for (const target of targets) {
        try {
          const report = await autoPullCloudSaves(session, {
            xuid,
            scid: target.scid,
            pfn: target.pfn,
            contractVersion,
          });
          totalFiles += report.filesDownloaded;
          totalBytes += report.totalBytes;
          results.push({ name: target.name, scid: target.scid, pfn: target.pfn, report });
        } catch (err) {
          results.push({
            name: target.name,
            scid: target.scid,
            pfn: target.pfn,
            error: err instanceof Error ? err.message : 'Auto-pull failed.',
          });
        }
      }

      res.json({
        results,
        totalFiles,
        totalBytes,
        summary: toPublicSummary(session),
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Batch auto-pull failed.' });
    }
  });

  app.post('/api/backups/bundle', requireSession, (req: Request, res: Response) => {
    try {
      const idsRaw = req.body?.backupIds;
      if (!Array.isArray(idsRaw) || idsRaw.length === 0) {
        res.status(400).json({ error: 'Provide at least one backupId to bundle.' });
        return;
      }
      const uniqueIds = Array.from(
        new Set(idsRaw.filter((id): id is string => typeof id === 'string' && id.trim().length > 0))
      ).slice(0, 100);

      const zipEntries: Array<{ name: string; data: Buffer }> = [];
      const manifestItems: Array<{
        archivePath: string;
        backupId: string;
        scid: string;
        subpath: string;
        method: string;
        sizeBytes: number;
        sha256: string;
        createdAt: string;
      }> = [];
      let totalBytes = 0;
      const maxBundleBytes = 96 * 1024 * 1024;

      for (const id of uniqueIds) {
        const resolved = resolveBackupFile(id.trim());
        if (!resolved) continue;
        const data = fs.readFileSync(resolved.filePath);
        if (totalBytes + data.length > maxBundleBytes) break;
        totalBytes += data.length;

        const cleanScid = resolved.entry.scid.replace(/[^a-zA-Z0-9-]/g, '_');
        const cleanSub =
          resolved.entry.subpath === '(root)'
            ? 'root_listing.bin'
            : `${resolved.entry.subpath.replace(/[^a-zA-Z0-9._\-/]/g, '_')}`;
        const ext = resolved.entry.method === 'AUTO_LIST' || resolved.entry.method === 'AUTO_MAP' ? '.meta' : '';
        const archivePath = `${cleanScid}/${resolved.entry.id.slice(0, 8)}_${cleanSub.replace(/\//g, '_')}${ext}`;

        zipEntries.push({ name: archivePath, data });
        manifestItems.push({
          archivePath,
          backupId: resolved.entry.id,
          scid: resolved.entry.scid,
          subpath: resolved.entry.subpath,
          method: resolved.entry.method,
          sizeBytes: resolved.entry.sizeBytes,
          sha256: resolved.entry.sha256,
          createdAt: resolved.entry.createdAt,
        });
      }

      if (zipEntries.length === 0) {
        res.status(404).json({ error: 'None of the requested backup snapshots were found on disk.' });
        return;
      }

      const rawLabel = typeof req.body?.label === 'string' ? req.body.label.trim() : 'xbox-saves';
      const safeLabel = rawLabel.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 64) || 'xbox-saves';
      const manifest = {
        createdAt: new Date().toISOString(),
        label: safeLabel,
        fileCount: manifestItems.length,
        totalBytes,
        files: manifestItems,
      };
      zipEntries.unshift({
        name: 'manifest.json',
        data: Buffer.from(JSON.stringify(manifest, null, 2), 'utf8'),
      });

      const zipBuf = buildStoreZip(zipEntries);
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', `attachment; filename="${safeLabel}.zip"`);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Length', String(zipBuf.length));
      res.send(zipBuf);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to build ZIP bundle.' });
    }
  });

  app.get('/api/keys/status', requireSession, (req: Request, res: Response) => {
    res.json(getSaveKeyStatus(req.xboxSession!.id));
  });

  app.post('/api/keys/import', requireSession, (req: Request, res: Response) => {
    try {
      const label = typeof req.body?.label === 'string' ? req.body.label : 'custom-key';
      const keyMaterial = typeof req.body?.keyMaterial === 'string' ? req.body.keyMaterial : '';
      const status = importSaveKey(req.xboxSession!.id, label, keyMaterial, 'manual', null);
      res.json(status);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid save key format.' });
    }
  });

  app.post('/api/keys/fetch', requireSession, async (req: Request, res: Response) => {
    try {
      const url = typeof req.body?.url === 'string' ? req.body.url : '';
      const label = typeof req.body?.label === 'string' ? req.body.label : undefined;
      const status = await fetchSaveKeyFromGitHub(req.xboxSession!.id, url, label);
      res.json(status);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to fetch save key from GitHub.' });
    }
  });

  app.delete('/api/keys', requireSession, (req: Request, res: Response) => {
    res.json(clearSaveKey(req.xboxSession!.id));
  });

  app.post('/api/packer/unpack', requireSession, (req: Request, res: Response) => {
    try {
      let inputBuf: Buffer | null = null;
      let subpath = '';
      if (typeof req.body?.backupId === 'string' && req.body.backupId.trim()) {
        const resolved = resolveBackupFile(req.body.backupId.trim());
        if (!resolved) {
          res.status(404).json({ error: 'Backup snapshot not found.' });
          return;
        }
        inputBuf = fs.readFileSync(resolved.filePath);
        subpath = resolved.entry.subpath === '(root)' ? '' : resolved.entry.subpath;
      } else if (typeof req.body?.dataBase64 === 'string' && req.body.dataBase64.trim()) {
        inputBuf = Buffer.from(req.body.dataBase64, 'base64');
      }
      if (!inputBuf) {
        res.status(400).json({ error: 'Provide either backupId or dataBase64 to unpack.' });
        return;
      }
      if (inputBuf.length > 24 * 1024 * 1024) {
        res.status(400).json({ error: 'Input exceeds 24 MB unpack limit.' });
        return;
      }
      const modeRaw = req.body?.decryptMode;
      const decryptMode: CipherMode = modeRaw === 'aes-gcm' || modeRaw === 'aes-cbc' ? modeRaw : 'none';
      const ivHex = typeof req.body?.ivHex === 'string' ? req.body.ivHex : undefined;
      const out = unpackSaveBlob(inputBuf, {
        decryptMode,
        ivHex,
        keyRecord: getSaveKeyRecord(req.xboxSession!.id),
      });
      res.json({ ...out, subpath });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unpack failed.' });
    }
  });

  app.post('/api/packer/repack', requireSession, (req: Request, res: Response) => {
    try {
      let inputBuf: Buffer | null = null;
      if (typeof req.body?.textPayload === 'string') {
        inputBuf = Buffer.from(req.body.textPayload, 'utf8');
      } else if (typeof req.body?.dataBase64 === 'string') {
        inputBuf = Buffer.from(req.body.dataBase64, 'base64');
      }
      if (!inputBuf) {
        res.status(400).json({ error: 'Provide textPayload or dataBase64 to repack.' });
        return;
      }
      if (inputBuf.length > 24 * 1024 * 1024) {
        res.status(400).json({ error: 'Input exceeds 24 MB repack limit.' });
        return;
      }
      const modeRaw = req.body?.encryptMode;
      const encryptMode: CipherMode = modeRaw === 'aes-gcm' || modeRaw === 'aes-cbc' ? modeRaw : 'none';
      const ivHex = typeof req.body?.ivHex === 'string' ? req.body.ivHex : undefined;
      const out = repackSaveBlob(inputBuf, {
        compressGzip: Boolean(req.body?.compressGzip),
        encryptMode,
        ivHex,
        keyRecord: getSaveKeyRecord(req.xboxSession!.id),
      });
      res.json({
        dataBase64: out.payload.toString('base64'),
        sizeBytes: out.sizeBytes,
        sha256: out.sha256,
        ivHex: out.ivHex,
        authTagHex: out.authTagHex,
        notes: out.notes,
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Repack failed.' });
    }
  });

  app.post('/api/storage/auto-push', requireSession, async (req: Request, res: Response) => {
    try {
      if (req.body?.confirmWrite !== true) {
        res.status(400).json({ error: 'Explicit confirmation (confirmWrite: true) is required before pushing.' });
        return;
      }
      const xuid = typeof req.body?.xuid === 'string' ? req.body.xuid.trim() : '';
      const scid = typeof req.body?.scid === 'string' ? req.body.scid.trim() : '';
      const subpath = typeof req.body?.subpath === 'string' ? req.body.subpath.trim() : '';
      const pfn = typeof req.body?.pfn === 'string' ? req.body.pfn.trim() : '';
      const contractVersion =
        typeof req.body?.contractVersion === 'string' ? req.body.contractVersion.trim() : '107';
      const ifMatch = typeof req.body?.ifMatch === 'string' ? req.body.ifMatch.trim() : undefined;
      const contentType =
        typeof req.body?.contentType === 'string' ? req.body.contentType.trim() : 'application/octet-stream';

      let rawBuf: Buffer;
      if (typeof req.body?.textPayload === 'string') {
        rawBuf = Buffer.from(req.body.textPayload, 'utf8');
      } else if (typeof req.body?.dataBase64 === 'string') {
        rawBuf = Buffer.from(req.body.dataBase64, 'base64');
      } else {
        res.status(400).json({ error: 'Provide textPayload or dataBase64 to push.' });
        return;
      }
      if (rawBuf.length > 16 * 1024 * 1024) {
        res.status(400).json({ error: 'Payload exceeds 16 MB upload limit.' });
        return;
      }

      // Optionally repack (gzip / encrypt) right before pushing
      const encRaw = req.body?.encryptMode;
      const encryptMode: CipherMode = encRaw === 'aes-gcm' || encRaw === 'aes-cbc' ? encRaw : 'none';
      const compressGzip = Boolean(req.body?.compressGzip);
      const ivHex = typeof req.body?.ivHex === 'string' ? req.body.ivHex : undefined;

      const packed =
        compressGzip || encryptMode !== 'none'
          ? repackSaveBlob(rawBuf, {
              compressGzip,
              encryptMode,
              ivHex,
              keyRecord: getSaveKeyRecord(req.xboxSession!.id),
            })
          : { payload: rawBuf, notes: [] as string[] };

      const report = await autoPushCloudSave(req.xboxSession!, {
        xuid,
        scid,
        subpath,
        payload: packed.payload,
        pfn,
        contractVersion,
        ifMatch,
        contentType,
        confirmWrite: true,
      });
      res.json({
        report,
        packNotes: packed.notes,
        summary: toPublicSummary(req.xboxSession!),
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Auto-push failed.' });
    }
  });

  // Return JSON for unknown /api routes
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API route not found.' });
  });

  if (!isProduction) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output missing. Run npm run build.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Connected Storage Workbench listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
