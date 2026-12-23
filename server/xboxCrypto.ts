import crypto from 'node:crypto';

export interface ProofKeyPair {
  deviceId: string;
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  jwkPublic: {
    kty: string;
    crv: string;
    x: string;
    y: string;
    alg: string;
    use: string;
  };
  createdAt: string;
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

const FILETIME_EPOCH_OFFSET_SEC = 11644473600n;
const TICKS_PER_SECOND = 10000000n;
const SIGNATURE_POLICY_BYTES = Buffer.from([0x00, 0x00, 0x00, 0x01]);

export function generateProofKeyPair(): ProofKeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1', // NIST P-256 / secp256r1
  });

  const exported = publicKey.export({ format: 'jwk' }) as {
    kty: string;
    crv: string;
    x: string;
    y: string;
  };

  return {
    deviceId: `{${crypto.randomUUID().toUpperCase()}}`,
    privateKey,
    publicKey,
    jwkPublic: {
      kty: exported.kty,
      crv: exported.crv,
      x: exported.x,
      y: exported.y,
      alg: 'ES256',
      use: 'sig',
    },
    createdAt: new Date().toISOString(),
  };
}

export function getWindowsFiletimeBigInt(unixMs: number = Date.now()): bigint {
  const ms = BigInt(Math.floor(unixMs));
  // Convert Unix milliseconds to 100ns intervals since 1601-01-01T00:00:00Z
  return (ms / 1000n + FILETIME_EPOCH_OFFSET_SEC) * TICKS_PER_SECOND + (ms % 1000n) * 10000n;
}

/**
 * Convert an ASN.1 DER-encoded ECDSA signature into fixed 64-byte IEEE P1363 (R || S) format.
 */
function derToRawP256(derSig: Buffer): Buffer {
  let offset = 0;
  if (derSig[offset++] !== 0x30) {
    throw new Error('Invalid DER signature: missing SEQUENCE tag');
  }
  const seqLen = derSig[offset++];
  if (seqLen & 0x80) {
    const lenBytes = seqLen & 0x7f;
    offset += lenBytes;
  }

  if (derSig[offset++] !== 0x02) {
    throw new Error('Invalid DER signature: missing INTEGER tag for R');
  }
  const rLen = derSig[offset++];
  let r = derSig.subarray(offset, offset + rLen);
  offset += rLen;

  if (derSig[offset++] !== 0x02) {
    throw new Error('Invalid DER signature: missing INTEGER tag for S');
  }
  const sLen = derSig[offset++];
  let s = derSig.subarray(offset, offset + sLen);

  // Strip sign padding byte(s) if present
  while (r.length > 32 && r[0] === 0x00) r = r.subarray(1);
  while (s.length > 32 && s[0] === 0x00) s = s.subarray(1);

  if (r.length > 32 || s.length > 32) {
    throw new Error('Invalid P-256 signature component length');
  }

  const out = Buffer.alloc(64);
  r.copy(out, 32 - r.length);
  s.copy(out, 64 - s.length);
  return out;
}

export function signXboxRequest(
  keyPair: ProofKeyPair,
  method: string,
  pathAndQuery: string,
  authorizationHeader: string,
  body: Buffer
): SignatureBreakdown {
  const normalizedMethod = method.toUpperCase();
  const filetime = getWindowsFiletimeBigInt();
  const tsBuf = Buffer.alloc(8);
  tsBuf.writeBigUInt64BE(filetime, 0);

  const nullByte = Buffer.from([0x00]);
  const payload = Buffer.concat([
    SIGNATURE_POLICY_BYTES,
    nullByte,
    tsBuf,
    nullByte,
    Buffer.from(normalizedMethod, 'utf8'),
    nullByte,
    Buffer.from(pathAndQuery, 'utf8'),
    nullByte,
    Buffer.from(authorizationHeader, 'utf8'),
    nullByte,
    body,
    nullByte,
  ]);

  const derSig = crypto.sign('sha256', payload, keyPair.privateKey);
  const rawSig = derToRawP256(derSig);
  const headerBlob = Buffer.concat([SIGNATURE_POLICY_BYTES, tsBuf, rawSig]);
  const headerValue = headerBlob.toString('base64');

  return {
    headerValue,
    policyHex: SIGNATURE_POLICY_BYTES.toString('hex').toUpperCase(),
    filetime: filetime.toString(),
    filetimeHex: tsBuf.toString('hex').toUpperCase(),
    method: normalizedMethod,
    pathAndQuery,
    authHeaderLength: Buffer.byteLength(authorizationHeader, 'utf8'),
    bodyLength: body.length,
    bodySha256: crypto.createHash('sha256').update(body).digest('hex'),
    payloadByteLength: payload.length,
    rawSignatureBase64: rawSig.toString('base64'),
    deviceId: keyPair.deviceId,
    publicKeyX: keyPair.jwkPublic.x,
    publicKeyY: keyPair.jwkPublic.y,
  };
}

export function sha256Hex(data: Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}
