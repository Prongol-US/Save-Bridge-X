export interface ParsedContainerEntry {
  name: string;
  altName: string;
  metaText: string;
  blobNumber: number;
  unknownFlags: number;
  folderGuid: string;
  modifiedIso: string | null;
  unknownU64: string;
  sizeBytes: string;
}

export interface ParsedWgsIndex {
  fileName: string;
  totalBytes: number;
  sha256: string;
  parsedOk: boolean;
  error?: string;
  trailingBytes: number;
  header?: {
    version: number;
    containerCount: number;
    name: string;
    aumId: string;
    timestampIso: string | null;
    indexId: string;
  };
  entries: ParsedContainerEntry[];
  hexPreview: string;
}

const FILETIME_OFFSET = 116444736000000000n;

function filetimeToIso(ft: bigint): string | null {
  if (ft === 0n || ft < FILETIME_OFFSET) return null;
  const unixMs = Number((ft - FILETIME_OFFSET) / 10000n);
  const d = new Date(unixMs);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

function bytesLeToGuid(bytes: Uint8Array): string {
  const hex = (i: number) => bytes[i].toString(16).padStart(2, '0').toUpperCase();
  return (
    `${hex(3)}${hex(2)}${hex(1)}${hex(0)}-` +
    `${hex(5)}${hex(4)}-` +
    `${hex(7)}${hex(6)}-` +
    `${hex(8)}${hex(9)}-` +
    `${hex(10)}${hex(11)}${hex(12)}${hex(13)}${hex(14)}${hex(15)}`
  );
}

class SafeBinaryReader {
  private view: DataView;
  private bytes: Uint8Array;
  public pos = 0;

  constructor(buffer: ArrayBuffer) {
    this.view = new DataView(buffer);
    this.bytes = new Uint8Array(buffer);
  }

  get remaining(): number {
    return this.bytes.length - this.pos;
  }

  private ensure(n: number): void {
    if (this.pos + n > this.bytes.length) {
      throw new Error(`Unexpected end of file at offset ${this.pos} (needed ${n} bytes, total ${this.bytes.length}).`);
    }
  }

  u8(): number {
    this.ensure(1);
    const v = this.view.getUint8(this.pos);
    this.pos += 1;
    return v;
  }

  u32(): number {
    this.ensure(4);
    const v = this.view.getUint32(this.pos, true);
    this.pos += 4;
    return v;
  }

  u64(): bigint {
    this.ensure(8);
    const v = this.view.getBigUint64(this.pos, true);
    this.pos += 8;
    return v;
  }

  utf16LenPrefixed(): string {
    const charLen = this.u32();
    if (charLen > 4096) {
      throw new Error(`Implausible UTF-16 string length (${charLen}) at offset ${this.pos - 4}. Schema layout differs.`);
    }
    const byteLen = charLen * 2;
    this.ensure(byteLen);
    const slice = this.bytes.subarray(this.pos, this.pos + byteLen);
    this.pos += byteLen;
    return new TextDecoder('utf-16le').decode(slice).replace(/\0+$/, '');
  }

  guidLe(): string {
    this.ensure(16);
    const slice = this.bytes.subarray(this.pos, this.pos + 16);
    this.pos += 16;
    return bytesLeToGuid(slice);
  }
}

export function buildHexDump(bytes: Uint8Array, maxBytes: number = 1024): string {
  const slice = bytes.subarray(0, maxBytes);
  const lines: string[] = [];
  for (let i = 0; i < slice.length; i += 16) {
    const chunk = slice.subarray(i, i + 16);
    const hex = Array.from(chunk)
      .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
      .join(' ')
      .padEnd(47, ' ');
    const ascii = Array.from(chunk)
      .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.'))
      .join('');
    lines.push(`${i.toString(16).padStart(6, '0').toUpperCase()}  ${hex}  ${ascii}`);
  }
  if (bytes.length > maxBytes) {
    lines.push(`... (${bytes.length - maxBytes} additional bytes not shown)`);
  }
  return lines.join('\n');
}

export async function sha256Buffer(buffer: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function inspectWgsFile(file: File): Promise<ParsedWgsIndex> {
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  const sha256 = await sha256Buffer(buffer);
  const hexPreview = buildHexDump(bytes);

  try {
    const r = new SafeBinaryReader(buffer);
    const version = r.u32();
    const containerCount = r.u32();
    if (containerCount > 5000) {
      throw new Error(`Implausible container count (${containerCount}) for WGS index.`);
    }
    r.u32(); // header unknown/padding
    const name = r.utf16LenPrefixed();
    const aumId = r.utf16LenPrefixed();
    const timestampIso = filetimeToIso(r.u64());
    r.u32(); // unknown DWORD
    const indexId = r.utf16LenPrefixed();
    r.u64(); // unknown QWORD

    const entries: ParsedContainerEntry[] = [];
    for (let i = 0; i < containerCount; i += 1) {
      const cName = r.utf16LenPrefixed();
      const altName = r.utf16LenPrefixed();
      const metaText = r.utf16LenPrefixed();
      const blobNumber = r.u8();
      const unknownFlags = r.u32();
      const folderGuid = r.guidLe();
      const modifiedIso = filetimeToIso(r.u64());
      const unknownU64 = r.u64().toString();
      const sizeBytes = r.u64().toString();
      entries.push({
        name: cName,
        altName,
        metaText,
        blobNumber,
        unknownFlags,
        folderGuid,
        modifiedIso,
        unknownU64,
        sizeBytes,
      });
    }

    return {
      fileName: file.name,
      totalBytes: bytes.length,
      sha256,
      parsedOk: r.remaining === 0,
      error: r.remaining !== 0 ? `Parsed header and ${entries.length} entries, but ${r.remaining} trailing bytes remain. Check game-specific schema before writing back.` : undefined,
      trailingBytes: r.remaining,
      header: {
        version,
        containerCount,
        name,
        aumId,
        timestampIso,
        indexId,
      },
      entries,
      hexPreview,
    };
  } catch (err) {
    return {
      fileName: file.name,
      totalBytes: bytes.length,
      sha256,
      parsedOk: false,
      error: err instanceof Error ? err.message : 'Unable to parse file as containers.index (inspect hex dump below).',
      trailingBytes: 0,
      entries: [],
      hexPreview,
    };
  }
}
