export interface ZipEntryInfo {
  name: string;
  compressionMethod: number;
  compressedSize: number;
  uncompressedSize: number;
  crc32: number;
  localHeaderOffset: number;
}

export interface ExportedComponentInfo {
  type: 'activity' | 'service' | 'receiver' | 'provider';
  name: string;
  reason: 'explicit_exported_true' | 'implicit_intent_filter';
  permission?: string;
}

export interface ManifestExtractionResult {
  package_name: string | null;
  version_name: string | null;
  version_code: string | null;
  min_sdk: number | null;
  target_sdk: number | null;
  permissions: string[];
  permission_declarations: string[];
  activities: string[];
  services: string[];
  receivers: string[];
  providers: string[];
  exported_components: ExportedComponentInfo[];
  warnings: string[];
}

export interface ApiIndicator {
  category:
    | 'sms'
    | 'telephony'
    | 'accessibility'
    | 'reflection'
    | 'dynamic_code_loading'
    | 'network'
    | 'crypto'
    | 'execution'
    | 'file_system'
    | 'webview';
  indicator: string;
  matched_string: string;
  source: string;
}

export interface SuspiciousStringFinding {
  value: string;
  reason: string;
  source: string;
}

export interface ExtractedUrlFinding {
  url: string;
  domain: string;
  source: string;
}

export interface DexInspectionResult {
  dex_files: Array<{
    file_name: string;
    size_bytes: number;
    valid_header: boolean;
    dex_version: string | null;
    string_count: number;
  }>;
  api_indicators: ApiIndicator[];
  suspicious_strings: SuspiciousStringFinding[];
  urls: ExtractedUrlFinding[];
  warnings: string[];
}

export interface CertificateFileInfo {
  file_name: string;
  signature_algorithm_hint: string;
  sha256_digest: string;
  size_bytes: number;
  subject_hints: string[];
}

export interface CertificateInspectionResult {
  has_v1_jar_signature: boolean;
  has_apk_signing_block_v2_plus: boolean;
  cryptographic_verification_performed: false;
  verification_status:
    | 'metadata_inspected_not_cryptographically_verified'
    | 'no_signing_metadata_found';
  signing_files: string[];
  certificates: CertificateFileInfo[];
  warnings: string[];
}

export interface ApkExtractionOutput {
  scan_id: string;
  file_name: string;
  sha256: string;
  file_size: number;
  package_name: string | null;
  version_name: string | null;
  version_code: string | null;
  min_sdk: number | null;
  target_sdk: number | null;
  permissions: string[];
  permission_declarations: string[];
  activities: string[];
  services: string[];
  receivers: string[];
  providers: string[];
  exported_components: ExportedComponentInfo[];
  dex_files: DexInspectionResult['dex_files'];
  api_indicators: ApiIndicator[];
  suspicious_strings: SuspiciousStringFinding[];
  urls: ExtractedUrlFinding[];
  certificate_info: CertificateInspectionResult;
  native_libraries: string[];
  assets: string[];
  extraction_status: 'completed' | 'completed_with_warnings';
  extraction_warnings: string[];
}
