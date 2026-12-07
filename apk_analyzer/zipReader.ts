import zlib from 'node:zlib';
import type { ZipEntryInfo } from './types';

export class ZipSecurityError extends Error {
  readonly code:
    | 'INVALID_ZIP'
    | 'CORRUPTED_ZIP'
    | 'PATH_TRAVERSAL'
    | 'ZIP_BOMB'
    | 'UNSUPPORTED_COMPRESSION'
    | 'ENTRY_TOO_LARGE';
  readonly statusCode: number;

  constructor(
    code: ZipSecurityError['code'],
    message: string,
    statusCode = 400,
  ) {
    super(message);
    this.name = 'ZipSecurityError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface ZipSafetyLimits {
  maxEntryCount: number;
  maxEntryUncompressedBytes: number;
  maxTotalUncompressedBytes: number;
  maxCompressionRatio: number;
  ratioCheckMinUncompressedBytes: number;
}

export const DEFAULT_ZIP_LIMITS: ZipSafetyLimits = {
  maxEntryCount: 10_000,
  maxEntryUncompressedBytes: 64 * 1024 * 1024, // 64 MB per entry
  maxTotalUncompressedBytes: 250 * 1024 * 1024, // 250 MB cumulative
  maxCompressionRatio: 100,
  ratioCheckMinUncompressedBytes: 2 * 1024 * 1024, // 2 MB threshold for ratio check
};

const EOCD_SIGNATURE = 0x06054b50;
const CD_SIGNATURE = 0x02014b50;
const LOCAL_FILE_SIGNATURE = 0x04034b50;
const ZIP64_SENTINEL_U32 = 0xffffffff;
const ZIP64_SENTINEL_U16 = 0xffff;

// Standard IEEE 802.3 CRC-32 table
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function computeCrc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function validateSafeZipEntryPath(entryName: string): void {
  if (!entryName || entryName.includes('\0')) {
    throw new ZipSecurityError(
      'PATH_TRAVERSAL',
      'ZIP entry contains empty or null-byte filename.',
    );
  }

  if (entryName.startsWith('/') || entryName.startsWith('\\')) {
    throw new ZipSecurityError(
      'PATH_TRAVERSAL',
      `Blocked absolute ZIP entry path: "${entryName}".`,
    );
  }

  if (/^[a-zA-Z]:/.test(entryName)) {
    throw new ZipSecurityError(
      'PATH_TRAVERSAL',
      `Blocked drive-prefixed ZIP entry path: "${entryName}".`,
    );
  }

  const normalized = entryName.replace(/\\/g, '/');
  const segments = normalized.split('/');
  if (segments.some((seg) => seg === '..')) {
    throw new ZipSecurityError(
      'PATH_TRAVERSAL',
      `Blocked path traversal ZIP entry: "${entryName}".`,
    );
  }
}

export interface ParsedZipArchive {
  entries: ZipEntryInfo[];
  centralDirectoryOffset: number;
  readEntryBuffer: (entry: ZipEntryInfo, maxBytes?: number) => Buffer;
}

export function parseZipArchive(
  archiveBuffer: Buffer,
  limits: ZipSafetyLimits = DEFAULT_ZIP_LIMITS,
): ParsedZipArchive {
  if (archiveBuffer.length < 22) {
    throw new ZipSecurityError(
      'INVALID_ZIP',
      'File is too small to be a valid ZIP/APK archive.',
    );
  }

  // Must start with ZIP local file header or empty archive EOCD
  const startSig = archiveBuffer.readUInt32LE(0);
  if (startSig !== LOCAL_FILE_SIGNATURE && startSig !== EOCD_SIGNATURE) {
    throw new ZipSecurityError(
      'INVALID_ZIP',
      'Invalid file signature: uploaded file is not a valid ZIP-structured APK.',
    );
  }

  // Search backwards for End of Central Directory (max 64KB comment + 22 bytes)
  const minOffset = Math.max(0, archiveBuffer.length - (0xffff + 22));
  let eocdOffset = -1;
  for (let i = archiveBuffer.length - 22; i >= minOffset; i--) {
    if (archiveBuffer.readUInt32LE(i) === EOCD_SIGNATURE) {
      const commentLen = archiveBuffer.readUInt16LE(i + 20);
      if (i + 22 + commentLen === archiveBuffer.length) {
        eocdOffset = i;
        break;
      }
    }
  }

  if (eocdOffset === -1) {
    throw new ZipSecurityError(
      'CORRUPTED_ZIP',
      'Corrupted archive: missing ZIP End of Central Directory record.',
    );
  }

  const diskNumber = archiveBuffer.readUInt16LE(eocdOffset + 4);
  const startDisk = archiveBuffer.readUInt16LE(eocdOffset + 6);
  const totalEntries = archiveBuffer.readUInt16LE(eocdOffset + 10);
  const centralDirSize = archiveBuffer.readUInt32LE(eocdOffset + 12);
  const centralDirOffset = archiveBuffer.readUInt32LE(eocdOffset + 16);

  if (diskNumber !== 0 || startDisk !== 0) {
    throw new ZipSecurityError(
      'CORRUPTED_ZIP',
      'Multi-disk ZIP archives are not supported for APK analysis.',
    );
  }

  if (
    totalEntries === ZIP64_SENTINEL_U16 ||
    centralDirSize === ZIP64_SENTINEL_U32 ||
    centralDirOffset === ZIP64_SENTINEL_U32
  ) {
    throw new ZipSecurityError(
      'ZIP_BOMB',
      'ZIP64 oversized archive headers exceed supported APK bounds.',
    );
  }

  if (totalEntries > limits.maxEntryCount) {
    throw new ZipSecurityError(
      'ZIP_BOMB',
      `Archive contains ${totalEntries} entries, exceeding the safety limit of ${limits.maxEntryCount}.`,
    );
  }

  if (
    centralDirOffset + centralDirSize > eocdOffset ||
    centralDirOffset > archiveBuffer.length
  ) {
    throw new ZipSecurityError(
      'CORRUPTED_ZIP',
      'Corrupted archive: Central Directory bounds extend past end of file.',
    );
  }

  const entries: ZipEntryInfo[] = [];
  let cursor = centralDirOffset;
  let cumulativeUncompressed = 0;

  for (let i = 0; i < totalEntries; i++) {
    if (cursor + 46 > centralDirOffset + centralDirSize) {
      throw new ZipSecurityError(
        'CORRUPTED_ZIP',
        'Corrupted archive: truncated Central Directory entry.',
      );
    }

    const sig = archiveBuffer.readUInt32LE(cursor);
    if (sig !== CD_SIGNATURE) {
      throw new ZipSecurityError(
        'CORRUPTED_ZIP',
        'Corrupted archive: invalid Central Directory header signature.',
      );
    }

    const flags = archiveBuffer.readUInt16LE(cursor + 8);
    const compressionMethod = archiveBuffer.readUInt16LE(cursor + 10);
    const crc32 = archiveBuffer.readUInt32LE(cursor + 16);
    const compressedSize = archiveBuffer.readUInt32LE(cursor + 20);
    const uncompressedSize = archiveBuffer.readUInt32LE(cursor + 24);
    const fileNameLen = archiveBuffer.readUInt16LE(cursor + 28);
    const extraLen = archiveBuffer.readUInt16LE(cursor + 30);
    const commentLen = archiveBuffer.readUInt16LE(cursor + 32);
    const localHeaderOffset = archiveBuffer.readUInt32LE(cursor + 42);

    const recordEnd = cursor + 46 + fileNameLen + extraLen + commentLen;
    if (recordEnd > centralDirOffset + centralDirSize) {
      throw new ZipSecurityError(
        'CORRUPTED_ZIP',
        'Corrupted archive: Central Directory filename/extra metadata out of bounds.',
      );
    }

    const utf8 = (flags & 0x0800) !== 0;
    const name = archiveBuffer.toString(
      utf8 ? 'utf8' : 'latin1',
      cursor + 46,
      cursor + 46 + fileNameLen,
    );

    validateSafeZipEntryPath(name);

    if (
      compressedSize === ZIP64_SENTINEL_U32 ||
      uncompressedSize === ZIP64_SENTINEL_U32
    ) {
      throw new ZipSecurityError(
        'ZIP_BOMB',
        `Entry "${name}" declares ZIP64 oversized payload.`,
      );
    }

    if (uncompressedSize > limits.maxEntryUncompressedBytes) {
      throw new ZipSecurityError(
        'ZIP_BOMB',
        `Entry "${name}" uncompressed size (${uncompressedSize} bytes) exceeds per-entry safety limit.`,
      );
    }

    if (
      uncompressedSize >= limits.ratioCheckMinUncompressedBytes &&
      uncompressedSize / Math.max(compressedSize, 1) > limits.maxCompressionRatio
    ) {
      throw new ZipSecurityError(
        'ZIP_BOMB',
        `Entry "${name}" exhibits suspicious compression ratio (${Math.round(
          uncompressedSize / Math.max(compressedSize, 1),
        )}:1), rejected as potential ZIP bomb.`,
      );
    }

    cumulativeUncompressed += uncompressedSize;
    if (cumulativeUncompressed > limits.maxTotalUncompressedBytes) {
      throw new ZipSecurityError(
        'ZIP_BOMB',
        `Total declared uncompressed size (${cumulativeUncompressed} bytes) exceeds archive safety limit.`,
      );
    }

    entries.push({
      name,
      compressionMethod,
      compressedSize,
      uncompressedSize,
      crc32,
      localHeaderOffset,
    });

    cursor = recordEnd;
  }

  function readEntryBuffer(entry: ZipEntryInfo, maxBytes?: number): Buffer {
    const effectiveLimit = Math.min(
      maxBytes ?? limits.maxEntryUncompressedBytes,
      limits.maxEntryUncompressedBytes,
    );

    if (entry.uncompressedSize > effectiveLimit) {
      throw new ZipSecurityError(
        'ENTRY_TOO_LARGE',
        `Entry "${entry.name}" (${entry.uncompressedSize} bytes) exceeds decompression cap (${effectiveLimit} bytes).`,
      );
    }

    if (entry.localHeaderOffset + 30 > archiveBuffer.length) {
      throw new ZipSecurityError(
        'CORRUPTED_ZIP',
        `Corrupted archive: local header offset out of bounds for "${entry.name}".`,
      );
    }

    const localSig = archiveBuffer.readUInt32LE(entry.localHeaderOffset);
    if (localSig !== LOCAL_FILE_SIGNATURE) {
      throw new ZipSecurityError(
        'CORRUPTED_ZIP',
        `Corrupted archive: invalid local file header for "${entry.name}".`,
      );
    }

    const localFileNameLen = archiveBuffer.readUInt16LE(entry.localHeaderOffset + 26);
    const localExtraLen = archiveBuffer.readUInt16LE(entry.localHeaderOffset + 28);
    const dataStart = entry.localHeaderOffset + 30 + localFileNameLen + localExtraLen;
    const dataEnd = dataStart + entry.compressedSize;

    if (dataStart > archiveBuffer.length || dataEnd > archiveBuffer.length) {
      throw new ZipSecurityError(
        'CORRUPTED_ZIP',
        `Corrupted archive: truncated entry payload for "${entry.name}".`,
      );
    }

    const compressedSlice = archiveBuffer.subarray(dataStart, dataEnd);
    let output: Buffer;

    if (entry.compressionMethod === 0) {
      if (compressedSlice.length > effectiveLimit) {
        throw new ZipSecurityError(
          'ZIP_BOMB',
          `Stored entry "${entry.name}" exceeds decompression limit.`,
        );
      }
      output = Buffer.from(compressedSlice);
    } else if (entry.compressionMethod === 8) {
      try {
        output = zlib.inflateRawSync(compressedSlice, {
          maxOutputLength: effectiveLimit,
        });
      } catch (err) {
        const errCode = (err as { code?: string })?.code;
        const msg = err instanceof Error ? err.message : '';
        if (
          errCode === 'ERR_BUFFER_TOO_LARGE' ||
          msg.includes('Cannot create a Buffer larger than') ||
          msg.includes('buffer length') ||
          msg.includes('maxOutputLength')
        ) {
          throw new ZipSecurityError(
            'ZIP_BOMB',
            `Entry "${entry.name}" inflated beyond allowed ${effectiveLimit}-byte limit (potential ZIP bomb).`,
          );
        }
        throw new ZipSecurityError(
          'CORRUPTED_ZIP',
          `Failed to decompress entry "${entry.name}": ${msg || 'corrupted deflate stream'}.`,
        );
      }
    } else {
      throw new ZipSecurityError(
        'UNSUPPORTED_COMPRESSION',
        `Entry "${entry.name}" uses unsupported ZIP compression method (${entry.compressionMethod}).`,
      );
    }

    if (entry.uncompressedSize > 0 && output.length !== entry.uncompressedSize) {
      throw new ZipSecurityError(
        'ZIP_BOMB',
        `Entry "${entry.name}" declared ${entry.uncompressedSize} bytes but inflated to ${output.length} bytes.`,
      );
    }

    const actualCrc = computeCrc32(output);
    if (actualCrc !== entry.crc32) {
      throw new ZipSecurityError(
        'CORRUPTED_ZIP',
        `CRC-32 mismatch while extracting "${entry.name}".`,
      );
    }

    return output;
  }

  return {
    entries,
    centralDirectoryOffset: centralDirOffset,
    readEntryBuffer,
  };
}
