export type EvidenceSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export type DetectionMethod =
  | 'static_manifest_inspection'
  | 'static_dex_reference'
  | 'static_heuristic_correlation'
  | 'static_archive_inspection'
  | 'imported_dynamic_report'
  | 'external_threat_intel_lookup'
  | 'cross_layer_correlation'
  | 'malformed_input_fallback';

export type EvidenceSourceType =
  | 'apk_extraction'
  | 'static_analysis'
  | 'dynamic_analysis'
  | 'external_threat_intelligence';

export const EVIDENCE_SCHEMA_VERSION = '4.0' as const;

export type EpistemicStatus =
  | 'static_indicator'
  | 'heuristic_suspicion'
  | 'observed_behaviour'
  | 'external_threat_intelligence';

export interface AnalysisFinding {
  finding_id: string;
  category: string;
  title: string;
  description: string;
  severity: EvidenceSeverity;
  confidence: number;
  evidence: string[];
  evidence_sources: string[];
  detection_method: DetectionMethod;
  epistemic_status: EpistemicStatus;
  limitations: string;
  timestamp?: string;
}

export type PermissionProtectionLevel =
  | 'normal'
  | 'dangerous'
  | 'signature_or_special'
  | 'unknown_or_custom';

export type PermissionCapabilityDomain =
  | 'sms'
  | 'call'
  | 'contacts'
  | 'location'
  | 'microphone'
  | 'camera'
  | 'storage'
  | 'network'
  | 'accessibility'
  | 'system_control'
  | 'other';

export interface ClassifiedPermission {
  permission: string;
  short_name: string;
  protection_level: PermissionProtectionLevel;
  capability_domain: PermissionCapabilityDomain;
  grant_status: 'requested_in_manifest_not_runtime_verified';
  rationale: string;
}

export interface PermissionCombinationAlert {
  combination_id: string;
  title: string;
  permissions_involved: string[];
  severity: EvidenceSeverity;
  confidence: number;
  explanation: string;
}

export interface PermissionIntelligenceResult {
  total_requested: number;
  counts_by_level: Record<PermissionProtectionLevel, number>;
  counts_by_domain: Record<string, number>;
  classified_permissions: ClassifiedPermission[];
  suspicious_combinations: PermissionCombinationAlert[];
  runtime_grant_note: string;
}

export interface SensitiveApiSummaryItem {
  category: string;
  indicator: string;
  matched_string: string;
  source: string;
  severity: EvidenceSeverity;
  interpretation: string;
}

export interface SensitiveApiAnalysisResult {
  total_indicators: number;
  categories_detected: string[];
  items: SensitiveApiSummaryItem[];
}

export interface ComponentExposureEntry {
  type: 'activity' | 'service' | 'receiver' | 'provider';
  name: string;
  export_reason: 'explicit_exported_true' | 'implicit_intent_filter';
  protected_by_permission: string | null;
  severity: EvidenceSeverity;
  exposure_explanation: string;
}

export interface ComponentExposureResult {
  total_components: number;
  counts_by_type: {
    activities: number;
    services: number;
    receivers: number;
    providers: number;
  };
  exported_count: number;
  unprotected_exported_count: number;
  exported_entries: ComponentExposureEntry[];
  assessment_note: string;
}

export interface AnalyzedUrlEntry {
  url: string;
  scheme: string;
  domain: string;
  port: string | null;
  source: string;
  is_cleartext_http: boolean;
  is_ip_literal: boolean;
  heuristic_flags: string[];
  threat_intel_match: string | null;
  severity: EvidenceSeverity;
  epistemic_status: EpistemicStatus;
}

export interface UrlDomainAnalysisResult {
  total_urls: number;
  cleartext_http_count: number;
  ip_literal_count: number;
  flagged_count: number;
  threat_intel_matches: number;
  urls: AnalyzedUrlEntry[];
  assessment_note: string;
}

export interface ObfuscationIndicatorsResult {
  reflection_detected: boolean;
  dynamic_code_loading_detected: boolean;
  native_libraries_count: number;
  dynamic_native_load_detected: boolean;
  suspicious_string_patterns_count: number;
  short_obfuscated_component_ratio: number;
  short_named_components: string[];
  assessment_note: string;
}

export interface StaticAnalysisResult {
  analysis_version: string;
  analyzed_at: string;
  scan_id: string;
  epistemic_notice: string;
  permission_intelligence: PermissionIntelligenceResult;
  sensitive_api_findings: SensitiveApiAnalysisResult;
  component_exposure: ComponentExposureResult;
  url_domain_intelligence: UrlDomainAnalysisResult;
  obfuscation_indicators: ObfuscationIndicatorsResult;
  findings: AnalysisFinding[];
  severity_counts: Record<EvidenceSeverity, number>;
}

export type DynamicObservationOrigin = 'directly_observed' | 'imported' | 'unavailable';

export type DynamicObservationCategory =
  | 'network'
  | 'dns'
  | 'file'
  | 'process'
  | 'sms_call'
  | 'accessibility'
  | 'runtime_other';

export interface DynamicObservation {
  observation_id: string;
  category: DynamicObservationCategory;
  indicator: string;
  description: string;
  severity: EvidenceSeverity;
  confidence: number;
  observation_origin: DynamicObservationOrigin;
  source: string;
  timestamp: string | null;
  raw_data: unknown;
}

export interface DynamicAnalysisResult {
  dynamic_analysis_status: 'unavailable' | 'imported';
  source_tool: string | null;
  imported_at: string | null;
  report_timestamp: string | null;
  reason: string;
  counts_by_category: Record<DynamicObservationCategory, number>;
  observations: DynamicObservation[];
  findings: AnalysisFinding[];
}

export interface RawEvidenceReference {
  raw_id: string;
  source_type: EvidenceSourceType;
  source_file: string | null;
  origin_finding_id: string;
  origin_timestamp: string | null;
  evidence_hash: string;
}

export interface ExternalThreatIntelFinding {
  intel_id: string;
  category: string;
  indicator: string;
  title: string;
  description: string;
  severity?: EvidenceSeverity | string;
  confidence?: number;
  source_name: string;
  source_file?: string | null;
  evidence?: string[];
  timestamp?: string | null;
  limitations?: string;
}

export interface EvidenceValidationWarning {
  code: string;
  raw_reference: string;
  message: string;
}

export interface NormalizedEvidenceItem {
  evidence_id: string;
  scan_id: string;
  schema_version: typeof EVIDENCE_SCHEMA_VERSION;
  category: string;
  indicator: string;
  title: string;
  description: string;
  severity: EvidenceSeverity;
  severity_basis: string;
  confidence: number;
  confidence_basis: string;
  source_type: EvidenceSourceType;
  source_file: string | null;
  source_layer: EvidenceSourceType;
  evidence_sources: string[];
  detection_method: DetectionMethod;
  epistemic_status: EpistemicStatus;
  timestamp: string | null;
  raw_evidence_reference: RawEvidenceReference[];
  related_evidence_ids: string[];
  supporting_evidence: string[];
  limitations: string;
  deduplicated_count: number;
}

export interface NormalizedEvidenceBundle {
  schema_version: typeof EVIDENCE_SCHEMA_VERSION;
  scan_id: string;
  input_digest: string;
  normalized_at: string;
  total_raw_findings: number;
  total_normalized_evidence: number;
  deduplicated_merged_count: number;
  correlation_records_count: number;
  counts_by_severity: Record<EvidenceSeverity, number>;
  counts_by_source_layer: Record<EvidenceSourceType, number>;
  counts_by_epistemic_status: Record<EpistemicStatus, number>;
  validation_warnings: EvidenceValidationWarning[];
  evidence: NormalizedEvidenceItem[];
}

export interface FullScanAnalysisRecord {
  scan_id: string;
  analyzed: boolean;
  static_status: 'pending' | 'completed';
  dynamic_status: 'unavailable' | 'imported';
  static_analysis: StaticAnalysisResult | null;
  dynamic_analysis: DynamicAnalysisResult;
  normalized_evidence: NormalizedEvidenceBundle | null;
  updated_at: string;
}
