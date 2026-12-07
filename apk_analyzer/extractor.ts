import crypto from 'node:crypto';
import fs from 'node:fs';
import { AxmlParseError, parseBinaryAndroidManifest } from './axmlParser';
import { inspectCertificates } from './certInspector';
import { inspectDexEntries } from './dexInspector';
import type { ApkExtractionOutput } from './types';
import { parseZipArchive, ZipSecurityError } from './zipReader';

export class ApkExtractionError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = 'ApkExtractionError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface ExtractApkOptions {
  fileName: string;
  maxFileSizeBytes?: number;
  scanId?: string;
}

const DEFAULT_MAX_APK_BYTES = 50 * 1024 * 1024;
const DEX_ENTRY_REGEX = /^classes(\d*)\.dex$/i;
const NATIVE_LIB_REGEX = /^lib\/[^/]+\/[^/]+\.so$/i;
const ASSET_ENTRY_REGEX = /^assets\/.+$/i;

export function extractApkFromBuffer(
  archiveBuffer: Buffer,
  options: ExtractApkOptions,
): ApkExtractionOutput {
  const maxBytes = options.maxFileSizeBytes ?? DEFAULT_MAX_APK_BYTES;
  const fileName = options.fileName;

  if (!fileName || !fileName.toLowerCase().endsWith('.apk')) {
    throw new ApkExtractionError(
      'INVALID_EXTENSION',
      'Invalid file extension. Only Android .apk files are supported.',
      400,
    );
  }

  if (archiveBuffer.length === 0) {
    throw new ApkExtractionError(
      'EMPTY_FILE',
      'Uploaded APK file is empty (0 bytes).',
      400,
    );
  }

  if (archiveBuffer.length > maxBytes) {
    throw new ApkExtractionError(
      'FILE_TOO_LARGE',
      `APK file size (${archiveBuffer.length} bytes) exceeds the ${Math.round(
        maxBytes / (1024 * 1024),
      )} MB limit.`,
      413,
    );
  }

  const scanId = options.scanId ?? crypto.randomUUID();
  const sha256 = crypto.createHash('sha256').update(archiveBuffer).digest('hex');

  let parsedZip;
  try {
    parsedZip = parseZipArchive(archiveBuffer);
  } catch (err) {
    if (err instanceof ZipSecurityError) {
      throw new ApkExtractionError(err.code, err.message, err.statusCode);
    }
    throw new ApkExtractionError(
      'ZIP_PARSE_FAILED',
      err instanceof Error ? err.message : 'Unable to parse APK archive.',
      400,
    );
  }

  const manifestEntry = parsedZip.entries.find(
    (entry) => entry.name === 'AndroidManifest.xml',
  );
  if (!manifestEntry) {
    throw new ApkExtractionError(
      'MISSING_MANIFEST',
      'Invalid APK structure: AndroidManifest.xml is missing from the archive root.',
      422,
    );
  }

  let manifestBuffer: Buffer;
  try {
    manifestBuffer = parsedZip.readEntryBuffer(manifestEntry, 16 * 1024 * 1024);
  } catch (err) {
    if (err instanceof ZipSecurityError) {
      throw new ApkExtractionError(err.code, err.message, err.statusCode);
    }
    throw new ApkExtractionError(
      'MANIFEST_READ_ERROR',
      err instanceof Error ? err.message : 'Failed to extract AndroidManifest.xml.',
      422,
    );
  }

  let manifest;
  try {
    manifest = parseBinaryAndroidManifest(manifestBuffer);
  } catch (err) {
    if (err instanceof AxmlParseError) {
      throw new ApkExtractionError('MALFORMED_MANIFEST', err.message, 422);
    }
    throw new ApkExtractionError(
      'MALFORMED_MANIFEST',
      err instanceof Error ? err.message : 'Failed to parse binary AndroidManifest.xml.',
      422,
    );
  }

  const extractionWarnings: string[] = [...manifest.warnings];

  // Inspect all classes*.dex files safely
  const dexEntryList = parsedZip.entries
    .filter((entry) => DEX_ENTRY_REGEX.test(entry.name))
    .sort((a, b) => a.name.localeCompare(b.name));

  const dexBuffers: Array<{ fileName: string; buffer: Buffer }> = [];
  for (const dexEntry of dexEntryList) {
    try {
      const buf = parsedZip.readEntryBuffer(dexEntry, 48 * 1024 * 1024);
      dexBuffers.push({ fileName: dexEntry.name, buffer: buf });
    } catch (err) {
      if (err instanceof ZipSecurityError && err.code === 'ZIP_BOMB') {
        throw new ApkExtractionError(err.code, err.message, err.statusCode);
      }
      extractionWarnings.push(
        `Unable to inspect ${dexEntry.name}: ${
          err instanceof Error ? err.message : 'unknown error'
        }`,
      );
    }
  }

  const dexResult = inspectDexEntries(dexBuffers);
  extractionWarnings.push(...dexResult.warnings);

  const certInfo = inspectCertificates(
    archiveBuffer,
    parsedZip.centralDirectoryOffset,
    parsedZip.entries,
    parsedZip.readEntryBuffer,
  );
  extractionWarnings.push(...certInfo.warnings);

  const nativeLibraries = parsedZip.entries
    .filter((entry) => NATIVE_LIB_REGEX.test(entry.name))
    .map((entry) => entry.name)
    .sort();

  const assets = parsedZip.entries
    .filter((entry) => ASSET_ENTRY_REGEX.test(entry.name) && !entry.name.endsWith('/'))
    .map((entry) => entry.name)
    .sort();

  const extractionStatus: ApkExtractionOutput['extraction_status'] =
    extractionWarnings.length > 0 ? 'completed_with_warnings' : 'completed';

  return {
    scan_id: scanId,
    file_name: fileName,
    sha256,
    file_size: archiveBuffer.length,
    package_name: manifest.package_name,
    version_name: manifest.version_name,
    version_code: manifest.version_code,
    min_sdk: manifest.min_sdk,
    target_sdk: manifest.target_sdk,
    permissions: manifest.permissions,
    permission_declarations: manifest.permission_declarations,
    activities: manifest.activities,
    services: manifest.services,
    receivers: manifest.receivers,
    providers: manifest.providers,
    exported_components: manifest.exported_components,
    dex_files: dexResult.dex_files,
    api_indicators: dexResult.api_indicators,
    suspicious_strings: dexResult.suspicious_strings,
    urls: dexResult.urls,
    certificate_info: certInfo,
    native_libraries: nativeLibraries,
    assets,
    extraction_status: extractionStatus,
    extraction_warnings: extractionWarnings,
  };
}

export async function extractApkFromFile(
  filePath: string,
  options: ExtractApkOptions,
): Promise<ApkExtractionOutput> {
  const maxBytes = options.maxFileSizeBytes ?? DEFAULT_MAX_APK_BYTES;
  const stats = await fs.promises.stat(filePath);
  if (stats.size > maxBytes) {
    throw new ApkExtractionError(
      'FILE_TOO_LARGE',
      `APK file size (${stats.size} bytes) exceeds the ${Math.round(
        maxBytes / (1024 * 1024),
      )} MB limit.`,
      413,
    );
  }
  const buffer = await fs.promises.readFile(filePath);
  return extractApkFromBuffer(buffer, options);
}
