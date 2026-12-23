import crypto from 'node:crypto';
import { generateProofKeyPair, ProofKeyPair, signXboxRequest } from './xboxCrypto.ts';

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

export interface ServerSession {
  id: string;
  createdAt: number;
  expiresAt: number;
  keyPair: ProofKeyPair;
  oauthClientId: string | null;
  deviceCode: string | null;
  msaAccessToken: string | null;
  msaRefreshToken: string | null;
  msaExpiresAt: number | null;
  deviceToken: string | null;
  deviceTokenExpiresAt: string | null;
  userToken: string | null;
  userTokenExpiresAt: string | null;
  xstsToken: string | null;
  xstsExpiresAt: string | null;
  xstsRelyingParty: string | null;
  uhs: string | null;
  xuid: string | null;
  gamertag: string | null;
  locks: Map<string, ActiveLockState>;
}

export interface PublicSessionSummary {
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

const SESSION_TTL_MS = 4 * 60 * 60 * 1000; // 4 hours
const sessions = new Map<string, ServerSession>();

// Strict HTTPS outbound host allowlist
const ALLOWED_HOSTS = new Set([
  'login.microsoftonline.com',
  'login.live.com',
  'device.auth.xboxlive.com',
  'user.auth.xboxlive.com',
  'xsts.auth.xboxlive.com',
  'profile.xboxlive.com',
  'titlehub.xboxlive.com',
  'titlestorage.xboxlive.com',
]);

export function assertAllowedXboxUrl(rawUrl: string): URL {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:') {
    throw new Error('Only HTTPS outbound requests are permitted.');
  }
  if (!ALLOWED_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new Error(`Host is not permitted: ${parsed.hostname}`);
  }
  return parsed;
}

function pruneExpiredSessions(): void {
  const now = Date.now();
  for (const [id, session] of sessions.entries()) {
    if (session.expiresAt <= now) {
      sessions.delete(id);
    }
  }
}

export function createSession(): ServerSession {
  pruneExpiredSessions();
  const now = Date.now();
  const session: ServerSession = {
    id: crypto.randomBytes(32).toString('hex'),
    createdAt: now,
    expiresAt: now + SESSION_TTL_MS,
    keyPair: generateProofKeyPair(),
    oauthClientId: null,
    deviceCode: null,
    msaAccessToken: null,
    msaRefreshToken: null,
    msaExpiresAt: null,
    deviceToken: null,
    deviceTokenExpiresAt: null,
    userToken: null,
    userTokenExpiresAt: null,
    xstsToken: null,
    xstsExpiresAt: null,
    xstsRelyingParty: null,
    uhs: null,
    xuid: null,
    gamertag: null,
    locks: new Map(),
  };
  sessions.set(session.id, session);
  return session;
}

export function getSession(sessionId: string | null | undefined): ServerSession | null {
  if (!sessionId) return null;
  pruneExpiredSessions();
  const session = sessions.get(sessionId) ?? null;
  if (session) {
    session.expiresAt = Date.now() + SESSION_TTL_MS;
  }
  return session;
}

export function destroySession(sessionId: string): boolean {
  return sessions.delete(sessionId);
}

export function toPublicSummary(session: ServerSession): PublicSessionSummary {
  return {
    sessionActive: true,
    serverClientIdConfigured: Boolean(process.env.XBOX_OAUTH_CLIENT_ID?.trim()),
    deviceId: session.keyPair.deviceId,
    publicKeyCreatedAt: session.keyPair.createdAt,
    hasMsaToken: Boolean(session.msaAccessToken),
    hasDeviceToken: Boolean(session.deviceToken),
    hasUserToken: Boolean(session.userToken),
    hasXstsToken: Boolean(session.xstsToken),
    xuid: session.xuid,
    gamertag: session.gamertag,
    relyingParty: session.xstsRelyingParty,
    xstsExpiresAt: session.xstsExpiresAt,
    activeLocks: Array.from(session.locks.values()),
  };
}

export function resolveClientId(): string {
  const fromEnv = process.env.XBOX_OAUTH_CLIENT_ID?.trim();
  if (!fromEnv) {
    throw new Error(
      'XBOX_OAUTH_CLIENT_ID is not configured on the server. Add your public Microsoft app client ID in .env or Settings -> Secrets to run OAuth Device Code sign-in.'
    );
  }
  return fromEnv;
}

export async function startDeviceCodeFlow(session: ServerSession): Promise<{
  userCode: string;
  verificationUri: string;
  expiresIn: number;
  interval: number;
  message: string;
}> {
  const clientId = resolveClientId();
  const url = assertAllowedXboxUrl('https://login.microsoftonline.com/consumers/oauth2/v2.0/devicecode');

  const form = new URLSearchParams({
    client_id: clientId,
    scope: 'XboxLive.signin offline_access',
  });

  const resp = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form.toString(),
  });

  const data = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(String(data.error_description || data.error || `Device code request failed (${resp.status})`));
  }

  session.oauthClientId = clientId;
  session.deviceCode = String(data.device_code || '');

  const rawUri = String(data.verification_uri || 'https://microsoft.com/link');
  const safeUri = rawUri.startsWith('https://') ? rawUri : 'https://microsoft.com/link';

  return {
    userCode: String(data.user_code || ''),
    verificationUri: safeUri,
    expiresIn: Number(data.expires_in || 900),
    interval: Number(data.interval || 5),
    message: String(data.message || `Open ${safeUri} and enter code ${data.user_code}`),
  };
}

export async function pollDeviceCodeFlow(session: ServerSession): Promise<{
  status: 'pending' | 'slow_down' | 'authorized' | 'error';
  message?: string;
}> {
  if (!session.deviceCode || !session.oauthClientId) {
    return { status: 'error', message: 'No active device code flow found for this session.' };
  }

  const url = assertAllowedXboxUrl('https://login.microsoftonline.com/consumers/oauth2/v2.0/token');
  const form = new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
    client_id: session.oauthClientId,
    device_code: session.deviceCode,
  });

  const resp = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form.toString(),
  });

  const data = (await resp.json()) as Record<string, unknown>;
  if (resp.ok && data.access_token) {
    session.msaAccessToken = String(data.access_token);
    session.msaRefreshToken = data.refresh_token ? String(data.refresh_token) : null;
    session.msaExpiresAt = Date.now() + Number(data.expires_in || 3600) * 1000;
    session.deviceCode = null;
    return { status: 'authorized' };
  }

  const errCode = String(data.error || '');
  if (errCode === 'authorization_pending') {
    return { status: 'pending', message: 'Waiting for sign-in confirmation in your browser.' };
  }
  if (errCode === 'slow_down') {
    return { status: 'slow_down', message: 'Microsoft asked to slow down polling.' };
  }
  return {
    status: 'error',
    message: String(data.error_description || data.error || `Token exchange failed (${resp.status})`),
  };
}

export async function requestXboxDeviceToken(session: ServerSession): Promise<void> {
  const path = '/device/authenticate';
  const url = assertAllowedXboxUrl(`https://device.auth.xboxlive.com${path}`);
  const payload = {
    Properties: {
      AuthMethod: 'ProofOfPossession',
      Id: session.keyPair.deviceId,
      DeviceType: 'Win32',
      Version: '10.0.22631',
      ProofKey: session.keyPair.jwkPublic,
    },
    RelyingParty: 'http://auth.xboxlive.com',
    TokenType: 'JWT',
  };

  const bodyBuf = Buffer.from(JSON.stringify(payload), 'utf8');
  const sig = signXboxRequest(session.keyPair, 'POST', path, '', bodyBuf);

  const resp = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-xbl-contract-version': '1',
      Signature: sig.headerValue,
    },
    body: bodyBuf,
  });

  const text = await resp.text();
  if (!resp.ok) {
    throw new Error(`Device token request failed (${resp.status}): ${text.slice(0, 300)}`);
  }

  const data = JSON.parse(text) as { Token?: string; NotAfter?: string };
  if (!data.Token) {
    throw new Error('Device token response did not include a Token field.');
  }
  session.deviceToken = data.Token;
  session.deviceTokenExpiresAt = data.NotAfter ?? null;
}

export async function exchangeXboxTokens(
  session: ServerSession,
  relyingParty: string = 'http://xboxlive.com',
  sandboxId: string = 'RETAIL',
  rpsPrefix: 't=' | 'd=' = 'd='
): Promise<{
  relyingParty: string;
  xuid: string;
  gamertag: string | null;
  uhsPreview: string;
  expiresAt: string | null;
  usedDeviceToken: boolean;
}> {
  if (!session.msaAccessToken) {
    throw new Error('Complete OAuth Device Code sign-in first before exchanging for Xbox Live tokens.');
  }

  // Validate relyingParty allowlist (prevent unexpected token scoping)
  const ALLOWED_RPS = new Set(['http://xboxlive.com', 'https://xboxlive.com', 'http://titlestorage.xboxlive.com']);
  const safeRp = ALLOWED_RPS.has(relyingParty) ? relyingParty : 'http://xboxlive.com';
  const safeSandbox = /^[A-Z0-9._-]{2,32}$/i.test(sandboxId) ? sandboxId : 'RETAIL';

  // Step 1: PoP Device Token (optional fallback if rejected by environment)
  let usedDeviceToken = false;
  try {
    await requestXboxDeviceToken(session);
    usedDeviceToken = Boolean(session.deviceToken);
  } catch {
    session.deviceToken = null;
    usedDeviceToken = false;
  }

  // Step 2: User Token (XASU)
  const userPath = '/user/authenticate';
  const userUrl = assertAllowedXboxUrl(`https://user.auth.xboxlive.com${userPath}`);
  const userBody = Buffer.from(
    JSON.stringify({
      Properties: {
        AuthMethod: 'RPS',
        SiteName: 'user.auth.xboxlive.com',
        RpsTicket: `${rpsPrefix}${session.msaAccessToken}`,
      },
      RelyingParty: 'http://auth.xboxlive.com',
      TokenType: 'JWT',
    }),
    'utf8'
  );
  const userSig = signXboxRequest(session.keyPair, 'POST', userPath, '', userBody);

  const userResp = await fetch(userUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'x-xbl-contract-version': '1',
      Signature: userSig.headerValue,
    },
    body: userBody,
  });

  const userText = await userResp.text();
  if (!userResp.ok) {
    throw new Error(`User token request failed (${userResp.status}): ${userText.slice(0, 300)}`);
  }
  const userData = JSON.parse(userText) as { Token?: string; NotAfter?: string };
  if (!userData.Token) {
    throw new Error('User token response did not include a Token field.');
  }
  session.userToken = userData.Token;
  session.userTokenExpiresAt = userData.NotAfter ?? null;

  // Step 3: XSTS Token
  const xstsPath = '/xsts/authorize';
  const xstsUrl = assertAllowedXboxUrl(`https://xsts.auth.xboxlive.com${xstsPath}`);
  const props: Record<string, unknown> = {
    SandboxId: safeSandbox,
    UserTokens: [session.userToken],
  };
  if (session.deviceToken) {
    props.DeviceToken = session.deviceToken;
  }

  const xstsBody = Buffer.from(
    JSON.stringify({
      Properties: props,
      RelyingParty: safeRp,
      TokenType: 'JWT',
    }),
    'utf8'
  );
  const xstsSig = signXboxRequest(session.keyPair, 'POST', xstsPath, '', xstsBody);

  const xstsResp = await fetch(xstsUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'x-xbl-contract-version': '1',
      Signature: xstsSig.headerValue,
    },
    body: xstsBody,
  });

  const xstsText = await xstsResp.text();
  if (!xstsResp.ok) {
    throw new Error(`XSTS authorization failed (${xstsResp.status}): ${xstsText.slice(0, 300)}`);
  }

  const xstsData = JSON.parse(xstsText) as {
    Token?: string;
    NotAfter?: string;
    DisplayClaims?: {
      xui?: Array<{ uhs?: string; xid?: string; gtg?: string }>;
    };
  };

  const xui = xstsData.DisplayClaims?.xui?.[0];
  if (!xstsData.Token || !xui?.uhs) {
    throw new Error('XSTS response is missing Token or uhs claim.');
  }

  session.xstsToken = xstsData.Token;
  session.xstsExpiresAt = xstsData.NotAfter ?? null;
  session.xstsRelyingParty = safeRp;
  session.uhs = xui.uhs;
  session.xuid = xui.xid ?? session.xuid;
  session.gamertag = xui.gtg ?? session.gamertag;

  return {
    relyingParty: safeRp,
    xuid: session.xuid ?? 'unknown',
    gamertag: session.gamertag,
    uhsPreview: `${xui.uhs.slice(0, 6)}...${xui.uhs.slice(-4)}`,
    expiresAt: session.xstsExpiresAt,
    usedDeviceToken,
  };
}

export async function fetchTitleHistory(session: ServerSession): Promise<TitleRecord[]> {
  if (!session.xstsToken || !session.uhs || !session.xuid) {
    throw new Error('Authenticate and acquire an XSTS token first.');
  }

  if (!/^\d{1,20}$/.test(session.xuid)) {
    throw new Error('Session XUID format is invalid.');
  }

  const path = `/users/xuid(${session.xuid})/titles/titlehistory/decoration/scid,detail`;
  const url = assertAllowedXboxUrl(`https://titlehub.xboxlive.com${path}`);
  const authHeader = `XBL3.0 x=${session.uhs};${session.xstsToken}`;
  const sig = signXboxRequest(session.keyPair, 'GET', path, authHeader, Buffer.alloc(0));

  const resp = await fetch(url, {
    method: 'GET',
    headers: {
      Authorization: authHeader,
      'x-xbl-contract-version': '2',
      Accept: 'application/json',
      'Accept-Language': 'en-US',
      Signature: sig.headerValue,
    },
  });

  const text = await resp.text();
  if (!resp.ok) {
    throw new Error(`Title Hub returned ${resp.status}: ${text.slice(0, 300)}`);
  }

  const parsed = JSON.parse(text) as { titles?: Array<Record<string, unknown>> };
  const rows = parsed.titles ?? [];

  return rows.map((t) => {
    const rawTitleId = t.titleId != null ? String(t.titleId) : '';
    let titleIdHex: string | null = null;
    if (/^\d+$/.test(rawTitleId)) {
      titleIdHex = BigInt(rawTitleId).toString(16).toUpperCase().padStart(8, '0');
    }
    const history = t.titleHistory as { lastTimePlayed?: string } | undefined;
    const rawImg = typeof t.displayImage === 'string' && t.displayImage.startsWith('https://') ? t.displayImage : null;

    return {
      name: String(t.name || 'Untitled'),
      titleId: rawTitleId,
      titleIdHex,
      scid: typeof t.serviceConfigId === 'string' ? t.serviceConfigId : null,
      pfn: typeof t.pfn === 'string' ? t.pfn : null,
      devices: Array.isArray(t.devices) ? t.devices.map(String) : [],
      lastTimePlayed: history?.lastTimePlayed ?? null,
      displayImage: rawImg,
    };
  });
}

const XBL_HEADER_RE = /^(?:XBL3\.0\s+x=)?([A-Za-z0-9+/=_\-]{4,128});([A-Za-z0-9._+/=_\-]{16,8192})$/;

/**
 * Validate and load a user-supplied ``XBL3.0 x=<uhs>;<xsts_token>`` header into server memory,
 * then attempt to resolve the real XUID and Gamertag from profile.xboxlive.com.
 */
export async function importXblAuthHeader(
  session: ServerSession,
  rawHeader: string,
  optionalXuid?: string
): Promise<{
  xuid: string | null;
  gamertag: string | null;
  uhsPreview: string;
  profileLookupOk: boolean;
  warning?: string;
}> {
  const cleaned = rawHeader.trim();
  if (/[\r\n\0]/.test(cleaned)) {
    throw new Error('Authorization header contains invalid control characters.');
  }
  const match = XBL_HEADER_RE.exec(cleaned);
  if (!match) {
    throw new Error('Invalid format. Expected "XBL3.0 x=<uhs>;<xsts_token>" without quotes.');
  }

  const uhs = match[1];
  const token = match[2];
  const authHeader = `XBL3.0 x=${uhs};${token}`;

  let resolvedXuid = optionalXuid && /^\d{1,20}$/.test(optionalXuid.trim()) ? optionalXuid.trim() : null;
  let resolvedGamertag: string | null = null;
  let profileLookupOk = false;
  let warning: string | undefined;

  try {
    const path = '/users/me/profile/settings?settings=Gamertag';
    const url = assertAllowedXboxUrl(`https://profile.xboxlive.com${path}`);
    const sig = signXboxRequest(session.keyPair, 'GET', path, authHeader, Buffer.alloc(0));
    const resp = await fetch(url, {
      method: 'GET',
      headers: {
        Authorization: authHeader,
        'x-xbl-contract-version': '2',
        Accept: 'application/json',
        Signature: sig.headerValue,
      },
    });
    if (resp.ok) {
      const data = (await resp.json()) as {
        profileUsers?: Array<{ id?: string; settings?: Array<{ id?: string; value?: string }> }>;
      };
      const user = data.profileUsers?.[0];
      if (user?.id && /^\d{1,20}$/.test(user.id)) {
        resolvedXuid = user.id;
      }
      const gtg = user?.settings?.find((s) => s.id === 'Gamertag')?.value;
      if (gtg) resolvedGamertag = gtg;
      profileLookupOk = Boolean(resolvedXuid);
    } else {
      warning = `Token imported, but profile.xboxlive.com returned HTTP ${resp.status}. Supply your XUID manually if needed.`;
    }
  } catch {
    warning = 'Token imported, but automatic XUID lookup could not reach profile.xboxlive.com.';
  }

  session.uhs = uhs;
  session.xstsToken = token;
  session.xstsRelyingParty = 'imported-xbl3';
  session.xstsExpiresAt = null;
  if (resolvedXuid) session.xuid = resolvedXuid;
  if (resolvedGamertag) session.gamertag = resolvedGamertag;

  return {
    xuid: session.xuid,
    gamertag: session.gamertag,
    uhsPreview: uhs.length >= 10 ? `${uhs.slice(0, 6)}...${uhs.slice(-4)}` : uhs,
    profileLookupOk,
    warning,
  };
}

