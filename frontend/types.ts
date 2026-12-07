export type DashboardTab = 'overview' | 'upload' | 'history';

export interface ModuleReadiness {
  module: string;
  stage: string;
  ready: boolean;
  mode: 'active' | 'pending_stage';
  summary: string;
}

export interface HealthResponse {
  status: 'ok' | 'error';
  service: string;
  currentStage: number;
  timestamp: string;
  environment: {
    runtime: string;
    nodeVersion: string;
    geminiApiKeyConfigured: boolean;
    maxApkSizeMb: number;
  };
  database: {
    connected: boolean;
    engine: string;
    scanCount: number;
  };
  modules: ModuleReadiness[];
  error?: string;
}

export interface ExportedComponentInfo {
  type: 'activity' | 'service' | 'receiver' | 'provider';
  name: string;
  reason: 'explicit_exported_true' | 'implicit_intent_filter';
  permission?: string;
}

export interface ApiIndicator {
  category: string;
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

export interface DexFileInfo {
  file_name: string;
  size_bytes: number;
  valid_header: boolean;
  dex_version: string | null;
  string_count: number;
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
  dex_files: DexFileInfo[];
  api_indicators: ApiIndicator[];
  suspicious_strings: SuspiciousStringFinding[];
  urls: ExtractedUrlFinding[];
  certificate_info: CertificateInspectionResult;
  native_libraries: string[];
  assets: string[];
  extraction_status: 'completed' | 'completed_with_warnings';
  extraction_warnings: string[];
}

export interface ScanRecordSummary {
  scan_id: string;
  file_name: string;
  file_size_bytes: number;
  sha256: string;
  package_name: string | null;
  version_name: string | null;
  version_code: string | null;
  risk_level: string | null;
  risk_score: number | null;
  ml_prediction: string | null;
  status: string;
  created_at: string;
}

export interface ScanRecordDetail extends ScanRecordSummary {
  extraction: ApkExtractionOutput | null;
}

export interface ScanListResponse {
  scans: ScanRecordSummary[];
  total: number;
}

export type EvidenceSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface AnalysisFinding {
  finding_id: string;
  category: string;
  title: string;
  description: string;
  severity: EvidenceSeverity;
  confidence: number;
  evidence: string[];
  evidence_sources: string[];
  detection_method: string;
  epistemic_status: string;
  limitations: string;
  timestamp?: string;
}

export interface StaticAnalysisResult {
  analysis_version: string;
  analyzed_at: string;
  scan_id: string;
  epistemic_notice: string;
  permission_intelligence: {
    total_requested: number;
    counts_by_level: Record<string, number>;
    counts_by_domain: Record<string, number>;
    classified_permissions: Array<{
      permission: string;
      short_name: string;
      protection_level: string;
      capability_domain: string;
      grant_status: string;
      rationale: string;
    }>;
    suspicious_combinations: Array<{
      combination_id: string;
      title: string;
      permissions_involved: string[];
      severity: EvidenceSeverity;
      confidence: number;
      explanation: string;
    }>;
    runtime_grant_note: string;
  };
  sensitive_api_findings: {
    total_indicators: number;
    categories_detected: string[];
    items: Array<{
      category: string;
      indicator: string;
      matched_string: string;
      source: string;
      severity: EvidenceSeverity;
      interpretation: string;
    }>;
  };
  component_exposure: {
    total_components: number;
    counts_by_type: {
      activities: number;
      services: number;
      receivers: number;
      providers: number;
    };
    exported_count: number;
    unprotected_exported_count: number;
    exported_entries: Array<{
      type: string;
      name: string;
      export_reason: string;
      protected_by_permission: string | null;
      severity: EvidenceSeverity;
      exposure_explanation: string;
    }>;
    assessment_note: string;
  };
  url_domain_intelligence: {
    total_urls: number;
    cleartext_http_count: number;
    ip_literal_count: number;
    flagged_count: number;
    threat_intel_matches: number;
    urls: Array<{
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
      epistemic_status: string;
    }>;
    assessment_note: string;
  };
  obfuscation_indicators: {
    reflection_detected: boolean;
    dynamic_code_loading_detected: boolean;
    native_libraries_count: number;
    dynamic_native_load_detected: boolean;
    suspicious_string_patterns_count: number;
    short_obfuscated_component_ratio: number;
    short_named_components: string[];
    assessment_note: string;
  };
  findings: AnalysisFinding[];
  severity_counts: Record<EvidenceSeverity, number>;
}

export interface DynamicAnalysisResult {
  dynamic_analysis_status: 'unavailable' | 'imported';
  source_tool: string | null;
  imported_at: string | null;
  report_timestamp: string | null;
  reason: string;
  counts_by_category: Record<string, number>;
  observations: Array<{
    observation_id: string;
    category: string;
    indicator: string;
    description: string;
    severity: EvidenceSeverity;
    confidence: number;
    observation_origin: string;
    source: string;
    timestamp: string | null;
  }>;
  findings: AnalysisFinding[];
}

export interface NormalizedEvidenceBundle {
  schema_version: string;
  scan_id: string;
  input_digest: string;
  normalized_at: string;
  total_raw_findings: number;
  total_normalized_evidence: number;
  deduplicated_merged_count: number;
  correlation_records_count: number;
  counts_by_severity: Record<EvidenceSeverity, number>;
  counts_by_source_layer: Record<string, number>;
  counts_by_epistemic_status: Record<string, number>;
  validation_warnings: Array<{
    code: string;
    raw_reference: string;
    message: string;
  }>;
  evidence: Array<{
    evidence_id: string;
    scan_id: string;
    schema_version: string;
    category: string;
    title: string;
    indicator: string;
    description: string;
    severity: EvidenceSeverity;
    severity_basis: string;
    confidence: number;
    confidence_basis: string;
    source_type: string;
    source_file: string | null;
    source_layer: string;
    evidence_sources: string[];
    detection_method: string;
    epistemic_status: string;
    timestamp: string | null;
    raw_evidence_reference: Array<{
      raw_id: string;
      source_type: string;
      source_file: string | null;
      origin_finding_id: string;
      origin_timestamp: string | null;
      evidence_hash: string;
    }>;
    related_evidence_ids: string[];
    supporting_evidence: string[];
    limitations: string;
    deduplicated_count: number;
  }>;
}

export interface MlFeatureVectorOutput {
  feature_schema_version: string;
  scan_id: string;
  evidence_schema_version: string;
  generated_at: string;
  feature_names: string[];
  features: number[];
  feature_map: Record<string, number>;
  missing_value_policy: string;
  feature_definitions: Array<{
    index: number;
    name: string;
    type: 'integer' | 'float' | 'binary';
    missing_value: number;
    description: string;
  }>;
}

export interface RagQueryContextBundle {
  rag_context_version: string;
  scan_id: string;
  evidence_schema_version: string;
  generated_at: string;
  total_queries: number;
  queries: Array<{
    query_id: string;
    priority: 'high' | 'medium' | 'low';
    topic: string;
    query_text: string;
    target_knowledge_domains: string[];
    source_evidence_ids: string[];
    epistemic_filter: string[];
    rationale: string;
  }>;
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

export type MalwareClassLabel = 'Benign' | 'Malicious';

export interface FeatureImportanceEntry {
  index: number;
  name: string;
  importance: number;
}

export interface ConfusionMatrixResult {
  labels: ['Benign', 'Malicious'];
  true_negative: number;
  false_positive: number;
  false_negative: number;
  true_positive: number;
}

export interface PerClassMetrics {
  precision: number;
  recall: number;
  f1_score: number;
  support: number;
}

export interface ModelEvaluationMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  roc_auc: number | null;
  false_positive_rate: number;
  false_negative_rate: number;
  confusion_matrix: ConfusionMatrixResult;
  per_class: Record<MalwareClassLabel, PerClassMetrics>;
  test_sample_count: number;
  validation_sample_count: number;
  accuracy_limitation_note: string;
}

export interface DatasetProvenanceSummary {
  dataset_id: string;
  dataset_name: string;
  dataset_type: 'experimental_synthetic_benchmark' | 'external_adapted_dataset';
  is_synthetic_experimental: boolean;
  license: string;
  source_notes: string;
  total_raw_records: number;
  duplicates_removed: number;
  unique_records_used: number;
  train_sample_count: number;
  validation_sample_count: number;
  test_sample_count: number;
  class_distribution: Record<MalwareClassLabel, number>;
  family_group_count: number;
  leakage_prevention: string;
  unmapped_external_features: string[];
}

export interface RandomForestHyperparameters {
  nEstimators: number;
  maxDepth: number;
  minSamplesSplit: number;
  minSamplesLeaf: number;
  maxFeatures: number;
  bootstrap: boolean;
  classWeight: 'balanced' | 'none';
  randomSeed: number;
}

export interface ModelRegistrySummary {
  available: true;
  model_id: string;
  model_version: string;
  algorithm: 'RandomForestClassifier';
  feature_schema_version: string;
  artifact_path: string;
  training_dataset: DatasetProvenanceSummary;
  training_sample_count: number;
  class_distribution: Record<MalwareClassLabel, number>;
  hyperparameters: RandomForestHyperparameters;
  evaluation_metrics: ModelEvaluationMetrics;
  feature_importance: FeatureImportanceEntry[];
  trained_at: string;
  random_seed: number;
  limitations: string[];
}

export type ActiveMlModelResponse =
  | ModelRegistrySummary
  | { available: false; reason: string };

export interface MlPredictionRecord {
  prediction_id: string;
  scan_id: string;
  model_id: string;
  model_version: string;
  algorithm: 'RandomForestClassifier';
  feature_schema_version: string;
  predicted_class: MalwareClassLabel;
  benign_probability: number;
  malicious_probability: number;
  probability_calibration_note: string;
  feature_vector: number[];
  feature_importance: FeatureImportanceEntry[];
  predicted_at: string;
}

export interface RunMlPredictionResponse {
  prediction: MlPredictionRecord;
  model_summary: ModelRegistrySummary;
  tree_votes?: {
    benign_trees: number;
    malicious_trees: number;
    total_trees: number;
  };
}

export interface GetScanPredictionResponse {
  predicted: boolean;
  prediction: MlPredictionRecord | null;
  model_summary?: ModelRegistrySummary | null;
}
