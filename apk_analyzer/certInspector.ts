import crypto from 'node:crypto';
import type {
  CertificateFileInfo,
  CertificateInspectionResult,
  ZipEntryInfo,
} from './types';

const APK_SIG_BLOCK_MAGIC = Buffer.from('APK Sig Block 42', 'ascii');
const V1_CERT_REGEX = /^META-INF\/[^/]+\.(RSA|DSA|EC)$/i;
const V1_META_REGEX = /^META-INF\/(MANIFEST\.MF|[^/]+\.SF|[^/]+\.(RSA|DSA|EC))$/i;

function extractAsn1PrintableHints(certBytes: Buffer): string[] {
  const hints = new Set<string>();
  let idx = 0;

  // Scan DER PrintableString (0x13) and UTF8String (0x0c) short-length values safely
  while (idx + 2 < certBytes.length && hints.size < 8) {
    const tag = certBytes[idx];
    const len = certBytes[idx + 1];
    if ((tag === 0x13 || tag === 0x0c) && len >= 3 && len <= 64 && idx + 2 + len <= certBytes.length) {
      const text = certBytes.toString('utf8', idx + 2, idx + 2 + len).trim();
      if (/^[\w .@\-+,/()]{3,64}$/.test(text) && !/^\d+$/.test(text)) {
        hints.add(text);
      }
    }
    idx++;
  }

  return Array.from(hints);
}

export function detectApkSigningBlockV2(
  archiveBuffer: Buffer,
  centralDirectoryOffset: number,
): boolean {
  if (centralDirectoryOffset < 24 || centralDirectoryOffset > archiveBuffer.length) {
    return false;
  }
  const magicStart = centralDirectoryOffset - 16;
  return archiveBuffer
    .subarray(magicStart, centralDirectoryOffset)
    .equals(APK_SIG_BLOCK_MAGIC);
}

export function inspectCertificates(
  archiveBuffer: Buffer,
  centralDirectoryOffset: number,
  entries: ZipEntryInfo[],
  readEntryBuffer: (entry: ZipEntryInfo, maxBytes?: number) => Buffer,
): CertificateInspectionResult {
  const signingFiles: string[] = [];
  const certificates: CertificateFileInfo[] = [];
  const warnings: string[] = [];

  const hasApkSigBlockV2 = detectApkSigningBlockV2(archiveBuffer, centralDirectoryOffset);

  for (const entry of entries) {
    if (V1_META_REGEX.test(entry.name)) {
      signingFiles.push(entry.name);
    }

    if (V1_CERT_REGEX.test(entry.name)) {
      const extMatch = entry.name.match(/\.(RSA|DSA|EC)$/i);
      const algHint = extMatch ? extMatch[1].toUpperCase() : 'UNKNOWN';
      try {
        // Limit certificate block read to 2 MB
        const certBytes = readEntryBuffer(entry, 2 * 1024 * 1024);
        const sha256Digest = crypto
          .createHash('sha256')
          .update(certBytes)
          .digest('hex');

        certificates.push({
          file_name: entry.name,
          signature_algorithm_hint: algHint,
          sha256_digest: sha256Digest,
          size_bytes: certBytes.length,
          subject_hints: extractAsn1PrintableHints(certBytes),
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Unable to read certificate file';
        warnings.push(`Certificate inspection warning for ${entry.name}: ${msg}`);
      }
    }
  }

  const hasV1 = certificates.length > 0;

  if (!hasV1 && !hasApkSigBlockV2) {
    warnings.push(
      'No JAR v1 signing certificates (META-INF/*.RSA|DSA|EC) or APK Signing Block v2+ header detected.',
    );
  } else {
    warnings.push(
      'Signing metadata inspected only; full cryptographic PKCS#7 / APK v2/v3 signature chain verification was not executed.',
    );
  }

  return {
    has_v1_jar_signature: hasV1,
    has_apk_signing_block_v2_plus: hasApkSigBlockV2,
    cryptographic_verification_performed: false,
    verification_status:
      hasV1 || hasApkSigBlockV2
        ? 'metadata_inspected_not_cryptographically_verified'
        : 'no_signing_metadata_found',
    signing_files: signingFiles,
    certificates,
    warnings,
  };
}
