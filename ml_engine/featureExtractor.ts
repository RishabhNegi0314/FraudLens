import type { NormalizedEvidenceBundle } from '../apk_analyzer/analysisTypes';
import type { ApkExtractionOutput } from '../apk_analyzer/types';

export const ML_FEATURE_SCHEMA_VERSION = '4.0' as const;

export interface MlFeatureDefinition {
  index: number;
  name: string;
  type: 'integer' | 'float' | 'binary';
  missing_value: number;
  description: string;
}

export const ML_FEATURE_DEFINITIONS: readonly MlFeatureDefinition[] = [
  {
    index: 0,
    name: 'total_normalized_evidence',
    type: 'integer',
    missing_value: 0,
    description: 'Total deduplicated normalized evidence records in the bundle.',
  },
  {
    index: 1,
    name: 'severity_critical_count',
    type: 'integer',
    missing_value: 0,
    description: 'Count of normalized evidence records with severity=critical.',
  },
  {
    index: 2,
    name: 'severity_high_count',
    type: 'integer',
    missing_value: 0,
    description: 'Count of normalized evidence records with severity=high.',
  },
  {
    index: 3,
    name: 'severity_medium_count',
    type: 'integer',
    missing_value: 0,
    description: 'Count of normalized evidence records with severity=medium.',
  },
  {
    index: 4,
    name: 'severity_low_count',
    type: 'integer',
    missing_value: 0,
    description: 'Count of normalized evidence records with severity=low.',
  },
  {
    index: 5,
    name: 'severity_info_count',
    type: 'integer',
    missing_value: 0,
    description: 'Count of normalized evidence records with severity=info.',
  },
  {
    index: 6,
    name: 'source_apk_extraction_count',
    type: 'integer',
    missing_value: 0,
    description: 'Count of normalized records originating from apk_extraction.',
  },
  {
    index: 7,
    name: 'source_static_analysis_count',
    type: 'integer',
    missing_value: 0,
    description: 'Count of normalized records originating from static_analysis.',
  },
  {
    index: 8,
    name: 'source_dynamic_analysis_count',
    type: 'integer',
    missing_value: 0,
    description: 'Count of normalized records originating from dynamic_analysis.',
  },
  {
    index: 9,
    name: 'source_external_threat_intel_count',
    type: 'integer',
    missing_value: 0,
    description: 'Count of normalized records originating from external_threat_intelligence.',
  },
  {
    index: 10,
    name: 'epistemic_static_indicator_count',
    type: 'integer',
    missing_value: 0,
    description: 'Count of normalized records with epistemic_status=static_indicator.',
  },
  {
    index: 11,
    name: 'epistemic_heuristic_suspicion_count',
    type: 'integer',
    missing_value: 0,
    description: 'Count of normalized records with epistemic_status=heuristic_suspicion.',
  },
  {
    index: 12,
    name: 'epistemic_observed_behaviour_count',
    type: 'integer',
    missing_value: 0,
    description: 'Count of normalized records with epistemic_status=observed_behaviour.',
  },
  {
    index: 13,
    name: 'correlation_records_count',
    type: 'integer',
    missing_value: 0,
    description: 'Count of correlation records linking multiple underlying indicators.',
  },
  {
    index: 14,
    name: 'mean_evidence_confidence',
    type: 'float',
    missing_value: 0,
    description: 'Arithmetic mean confidence [0.0..1.0] across normalized evidence records (0 if empty).',
  },
  {
    index: 15,
    name: 'max_evidence_confidence',
    type: 'float',
    missing_value: 0,
    description: 'Maximum confidence [0.0..1.0] across normalized evidence records (0 if empty).',
  },
  {
    index: 16,
    name: 'has_sms_capability_evidence',
    type: 'binary',
    missing_value: 0,
    description: '1 if SMS permission/API/dynamic evidence is present, else 0.',
  },
  {
    index: 17,
    name: 'has_accessibility_evidence',
    type: 'binary',
    missing_value: 0,
    description: '1 if AccessibilityService permission/API/dynamic evidence is present, else 0.',
  },
  {
    index: 18,
    name: 'has_dynamic_code_loading_evidence',
    type: 'binary',
    missing_value: 0,
    description: '1 if DexClassLoader/PathClassLoader evidence is present, else 0.',
  },
  {
    index: 19,
    name: 'has_reflection_evidence',
    type: 'binary',
    missing_value: 0,
    description: '1 if Java reflection evidence is present, else 0.',
  },
  {
    index: 20,
    name: 'has_unprotected_ipc_exposure',
    type: 'binary',
    missing_value: 0,
    description: '1 if unprotected exported service/receiver/provider evidence is present, else 0.',
  },
  {
    index: 21,
    name: 'has_ip_or_onion_url_evidence',
    type: 'binary',
    missing_value: 0,
    description: '1 if IPv4 literal URL or .onion endpoint indicator is present, else 0.',
  },
  {
    index: 22,
    name: 'dynamic_analysis_available',
    type: 'binary',
    missing_value: 0,
    description: '1 if imported dynamic analysis observations are present in normalized evidence, else 0.',
  },
  {
    index: 23,
    name: 'target_sdk_version',
    type: 'integer',
    missing_value: -1,
    description: 'Target Android SDK integer when extracted, or -1 if unavailable.',
  },
] as const;

export interface MlFeatureVectorOutput {
  feature_schema_version: typeof ML_FEATURE_SCHEMA_VERSION;
  scan_id: string;
  evidence_schema_version: string;
  generated_at: string;
  feature_names: string[];
  features: number[];
  feature_map: Record<string, number>;
  missing_value_policy: string;
  feature_definitions: readonly MlFeatureDefinition[];
}

function safeNonNegativeInt(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0
    ? Math.trunc(value)
    : 0;
}

export function extractMlFeatureVector(
  bundle: NormalizedEvidenceBundle,
  extraction?: ApkExtractionOutput | null,
): MlFeatureVectorOutput {
  const items = Array.isArray(bundle.evidence) ? bundle.evidence : [];

  const confidences = items
    .map((e) => e.confidence)
    .filter((c) => typeof c === 'number' && Number.isFinite(c) && c >= 0 && c <= 1);
  const meanConf =
    confidences.length > 0
      ? Number(
          (confidences.reduce((sum, val) => sum + val, 0) / confidences.length).toFixed(4),
        )
      : 0;
  const maxConf =
    confidences.length > 0 ? Number(Math.max(...confidences).toFixed(4)) : 0;

  const hasSms = items.some(
    (e) =>
      e.category === 'sensitive_api_sms' ||
      e.category === 'dynamic_sms_call' ||
      e.indicator.includes('sms') ||
      e.supporting_evidence.some((s) => /SMS/i.test(s)),
  )
    ? 1
    : 0;

  const hasAccessibility = items.some(
    (e) =>
      e.category === 'sensitive_api_accessibility' ||
      e.category === 'dynamic_accessibility' ||
      e.indicator.includes('accessibility'),
  )
    ? 1
    : 0;

  const hasDcl = items.some(
    (e) =>
      e.category === 'sensitive_api_dynamic_code_loading' ||
      e.indicator === 'obf-dynamic-code-loading',
  )
    ? 1
    : 0;

  const hasReflection = items.some(
    (e) =>
      e.category === 'sensitive_api_reflection' ||
      e.indicator === 'obf-java-reflection',
  )
    ? 1
    : 0;

  const hasUnprotectedIpc = items.some(
    (e) => e.indicator === 'component-unprotected-exported-ipc',
  )
    ? 1
    : 0;

  const hasIpOrOnion = items.some(
    (e) =>
      e.indicator === 'url-ip-literal-endpoints' ||
      e.indicator === 'url-onion-strings',
  )
    ? 1
    : 0;

  const dynamicAvailable =
    safeNonNegativeInt(bundle.counts_by_source_layer?.dynamic_analysis) > 0 ? 1 : 0;

  const targetSdk =
    typeof extraction?.target_sdk === 'number' &&
    Number.isFinite(extraction.target_sdk) &&
    extraction.target_sdk > 0
      ? Math.trunc(extraction.target_sdk)
      : -1;

  const featureValues: Record<string, number> = {
    total_normalized_evidence: safeNonNegativeInt(bundle.total_normalized_evidence),
    severity_critical_count: safeNonNegativeInt(bundle.counts_by_severity?.critical),
    severity_high_count: safeNonNegativeInt(bundle.counts_by_severity?.high),
    severity_medium_count: safeNonNegativeInt(bundle.counts_by_severity?.medium),
    severity_low_count: safeNonNegativeInt(bundle.counts_by_severity?.low),
    severity_info_count: safeNonNegativeInt(bundle.counts_by_severity?.info),
    source_apk_extraction_count: safeNonNegativeInt(
      bundle.counts_by_source_layer?.apk_extraction,
    ),
    source_static_analysis_count: safeNonNegativeInt(
      bundle.counts_by_source_layer?.static_analysis,
    ),
    source_dynamic_analysis_count: safeNonNegativeInt(
      bundle.counts_by_source_layer?.dynamic_analysis,
    ),
    source_external_threat_intel_count: safeNonNegativeInt(
      bundle.counts_by_source_layer?.external_threat_intelligence,
    ),
    epistemic_static_indicator_count: safeNonNegativeInt(
      bundle.counts_by_epistemic_status?.static_indicator,
    ),
    epistemic_heuristic_suspicion_count: safeNonNegativeInt(
      bundle.counts_by_epistemic_status?.heuristic_suspicion,
    ),
    epistemic_observed_behaviour_count: safeNonNegativeInt(
      bundle.counts_by_epistemic_status?.observed_behaviour,
    ),
    correlation_records_count: safeNonNegativeInt(bundle.correlation_records_count),
    mean_evidence_confidence: meanConf,
    max_evidence_confidence: maxConf,
    has_sms_capability_evidence: hasSms,
    has_accessibility_evidence: hasAccessibility,
    has_dynamic_code_loading_evidence: hasDcl,
    has_reflection_evidence: hasReflection,
    has_unprotected_ipc_exposure: hasUnprotectedIpc,
    has_ip_or_onion_url_evidence: hasIpOrOnion,
    dynamic_analysis_available: dynamicAvailable,
    target_sdk_version: targetSdk,
  };

  const featureNames = ML_FEATURE_DEFINITIONS.map((def) => def.name);
  const features = featureNames.map((name) => featureValues[name]);

  return {
    feature_schema_version: ML_FEATURE_SCHEMA_VERSION,
    scan_id: bundle.scan_id,
    evidence_schema_version: bundle.schema_version,
    generated_at: bundle.normalized_at,
    feature_names: featureNames,
    features,
    feature_map: featureValues,
    missing_value_policy:
      'All missing count, binary, and confidence features default deterministically to 0; unavailable target_sdk_version defaults to -1.',
    feature_definitions: ML_FEATURE_DEFINITIONS,
  };
}
