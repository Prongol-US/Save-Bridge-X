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
