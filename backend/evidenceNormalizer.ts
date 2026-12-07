import crypto from 'node:crypto';
import {
  EVIDENCE_SCHEMA_VERSION,
  type AnalysisFinding,
  type DetectionMethod,
  type DynamicAnalysisResult,
  type EpistemicStatus,
  type EvidenceSeverity,
  type EvidenceSourceType,
  type EvidenceValidationWarning,
  type ExternalThreatIntelFinding,
  type NormalizedEvidenceBundle,
  type NormalizedEvidenceItem,
  type RawEvidenceReference,
  type StaticAnalysisResult,
} from '../apk_analyzer/analysisTypes';
import type { ApkExtractionOutput } from '../apk_analyzer/types';

const SEVERITY_RANK: Record<EvidenceSeverity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const VALID_SEVERITIES = new Set<EvidenceSeverity>([
  'info',
  'low',
  'medium',
  'high',
  'critical',
]);

const VALID_EPISTEMIC_STATUSES = new Set<EpistemicStatus>([
  'static_indicator',
  'heuristic_suspicion',
  'observed_behaviour',
  'external_threat_intelligence',
]);

interface SanitizedEvidenceCandidate {
  raw_id: string;
  origin_finding_id: string;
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
  evidence_sources: string[];
  detection_method: DetectionMethod;
  epistemic_status: EpistemicStatus;
  timestamp: string | null;
  origin_timestamp: string | null;
  supporting_evidence: string[];
  evidence_hash: string;
  limitations: string;
}

export interface NormalizeEvidenceParams {
  extraction: ApkExtractionOutput;
  staticAnalysis: StaticAnalysisResult;
  dynamicAnalysis: DynamicAnalysisResult;
  threatIntelFindings?: unknown[];
  rawAdditionalFindings?: unknown[];
  normalizedAt?: string;
}

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function validateAndCoerceSeverity(
  rawSeverity: unknown,
  rawRef: string,
  warnings: EvidenceValidationWarning[],
): EvidenceSeverity {
  if (typeof rawSeverity === 'string') {
    const normalized = rawSeverity.trim().toLowerCase() as EvidenceSeverity;
    if (VALID_SEVERITIES.has(normalized)) {
      return normalized;
    }
  }
  warnings.push({
    code: 'INVALID_SEVERITY_COERCED',
    raw_reference: rawRef,
    message: `Invalid or missing severity "${String(rawSeverity)}"; coerced to "info" without discarding evidence.`,
  });
  return 'info';
}

function validateAndNormalizeTimestamp(
  rawTimestamp: unknown,
  rawRef: string,
  warnings: EvidenceValidationWarning[],
): { normalized: string | null; rawString: string | null } {
  if (rawTimestamp === null || rawTimestamp === undefined || rawTimestamp === '') {
    return { normalized: null, rawString: null };
  }
  if (typeof rawTimestamp !== 'string') {
    warnings.push({
      code: 'INVALID_TIMESTAMP_SANITIZED',
      raw_reference: rawRef,
      message: `Non-string timestamp encountered; timestamp set to null while preserving evidence.`,
    });
    return { normalized: null, rawString: String(rawTimestamp) };
  }
  const trimmed = rawTimestamp.trim();
  if (trimmed.length === 0) {
    return { normalized: null, rawString: null };
  }
  const parsed = Date.parse(trimmed);
  if (Number.isNaN(parsed)) {
    warnings.push({
      code: 'INVALID_TIMESTAMP_SANITIZED',
      raw_reference: rawRef,
      message: `Unparseable timestamp "${trimmed}"; normalized timestamp set to null and original value preserved in raw_evidence_reference.`,
    });
    return { normalized: null, rawString: trimmed };
  }
  return { normalized: new Date(parsed).toISOString(), rawString: trimmed };
}

/**
 * Deterministic confidence derivation strictly decoupled from severity.
 * Confidence measures observational certainty of the evidence source/method,
 * never the potential security impact (severity).
 */
function deriveConfidence(params: {
  rawConfidence: unknown;
  sourceType: EvidenceSourceType;
  detectionMethod: DetectionMethod;
  epistemicStatus: EpistemicStatus;
  supportingEvidenceCount: number;
  observationOrigin?: string;
  rawRef: string;
  warnings: EvidenceValidationWarning[];
}): { confidence: number; basis: string } {
  const {
    rawConfidence,
    sourceType,
    detectionMethod,
    epistemicStatus,
    supportingEvidenceCount,
    observationOrigin,
    rawRef,
    warnings,
  } = params;

  const hasValidRaw =
    typeof rawConfidence === 'number' &&
    Number.isFinite(rawConfidence) &&
    rawConfidence >= 0 &&
    rawConfidence <= 1;

  if (rawConfidence !== undefined && rawConfidence !== null && !hasValidRaw) {
    warnings.push({
      code: 'INVALID_CONFIDENCE_RECOVERED',
      raw_reference: rawRef,
      message: `Out-of-range or malformed confidence "${String(rawConfidence)}"; derived deterministically from source/method.`,
    });
  }

  if (sourceType === 'apk_extraction') {
    return {
      confidence: 0.95,
      basis: 'Deterministic binary archive/manifest structure inspection (independent of severity).',
    };
  }

  if (sourceType === 'dynamic_analysis') {
    const score = observationOrigin === 'directly_observed' ? 0.9 : 0.85;
    return {
      confidence: hasValidRaw ? Number(rawConfidence.toFixed(2)) : score,
      basis:
        observationOrigin === 'directly_observed'
          ? 'Directly observed runtime sandbox telemetry.'
          : 'Imported external dynamic analysis report with source/timestamp metadata.',
    };
  }

  if (sourceType === 'external_threat_intelligence') {
    return {
      confidence: hasValidRaw ? Number(rawConfidence.toFixed(2)) : 0.8,
      basis: 'External threat intelligence feed match weighted by source reliability.',
    };
  }

  if (detectionMethod === 'cross_layer_correlation') {
    const derived = Math.min(0.93, 0.78 + Math.min(0.15, supportingEvidenceCount * 0.03));
    return {
      confidence: Number(derived.toFixed(2)),
      basis: 'Derived from count of distinct corroborated evidence records across layers.',
    };
  }

  if (detectionMethod === 'static_manifest_inspection') {
    return {
      confidence: hasValidRaw ? Number(rawConfidence.toFixed(2)) : 0.92,
      basis: 'Directly parsed from binary AndroidManifest.xml declarations.',
    };
  }

  if (detectionMethod === 'static_dex_reference') {
    return {
      confidence: hasValidRaw ? Number(rawConfidence.toFixed(2)) : 0.8,
      basis: 'DEX bytecode symbol/string match (runtime reachability unverified statically).',
    };
  }

  if (detectionMethod === 'static_heuristic_correlation') {
    const derived = Math.min(0.88, 0.64 + Math.min(0.24, supportingEvidenceCount * 0.04));
    return {
      confidence: hasValidRaw ? Number(rawConfidence.toFixed(2)) : Number(derived.toFixed(2)),
      basis: `Heuristic multi-signal correlation (${supportingEvidenceCount} supporting indicator(s)); independent of severity.`,
    };
  }

  return {
    confidence: hasValidRaw ? Number(rawConfidence.toFixed(2)) : 0.5,
    basis: `Fallback baseline for epistemic status "${epistemicStatus}" after input validation.`,
  };
}

function buildSeverityBasis(
  sourceType: EvidenceSourceType,
  detectionMethod: DetectionMethod,
  epistemicStatus: EpistemicStatus,
): string {
  return `Impact-oriented severity assigned by ${sourceType} (${detectionMethod}, status=${epistemicStatus}); not derived from or equated to confidence.`;
}

function resolveCanonicalSourceFile(sources: string[]): string | null {
  const cleaned = Array.from(new Set(sources.map((s) => s.trim()).filter(Boolean)));
  if (cleaned.length === 0) return null;
  if (cleaned.length === 1) return cleaned[0];
  return cleaned.sort().join(', ');
}

function buildCandidate(params: {
  scanId: string;
  occurrenceIndex: number;
  originFindingId: string;
  category: string;
  indicator: string;
  title: string;
  description: string;
  severity: EvidenceSeverity;
  rawConfidence: unknown;
  sourceType: EvidenceSourceType;
  evidenceSources: string[];
  detectionMethod: DetectionMethod;
  epistemicStatus: EpistemicStatus;
  rawTimestamp: unknown;
  supportingEvidence: string[];
  limitations: string;
  observationOrigin?: string;
  warnings: EvidenceValidationWarning[];
}): SanitizedEvidenceCandidate {
  const cleanSources = Array.from(
    new Set(params.evidenceSources.map((s) => s.trim()).filter(Boolean)),
  );
  const sourceFile = resolveCanonicalSourceFile(cleanSources);
  const cleanSupporting = Array.from(
    new Set(params.supportingEvidence.map((s) => s.trim()).filter(Boolean)),
  ).sort();
  const evidenceHash = sha256Hex(cleanSupporting.join('\n')).slice(0, 16);

  const ts = validateAndNormalizeTimestamp(
    params.rawTimestamp,
    params.originFindingId,
    params.warnings,
  );
  const conf = deriveConfidence({
    rawConfidence: params.rawConfidence,
    sourceType: params.sourceType,
    detectionMethod: params.detectionMethod,
    epistemicStatus: params.epistemicStatus,
    supportingEvidenceCount: cleanSupporting.length,
    observationOrigin: params.observationOrigin,
    rawRef: params.originFindingId,
    warnings: params.warnings,
  });

  const rawId = sha256Hex(
    [
      params.scanId,
      params.sourceType,
      params.originFindingId,
      params.category,
      params.indicator,
      sourceFile ?? '',
      ts.normalized ?? '',
      evidenceHash,
      String(params.occurrenceIndex),
    ].join('|'),
  ).slice(0, 16);

  return {
    raw_id: rawId,
    origin_finding_id: params.originFindingId,
    category: params.category,
    indicator: params.indicator,
    title: params.title,
    description: params.description,
    severity: params.severity,
    severity_basis: buildSeverityBasis(
      params.sourceType,
      params.detectionMethod,
      params.epistemicStatus,
    ),
    confidence: conf.confidence,
    confidence_basis: conf.basis,
    source_type: params.sourceType,
    source_file: sourceFile,
    evidence_sources: cleanSources.length > 0 ? cleanSources : [params.sourceType],
    detection_method: params.detectionMethod,
    epistemic_status: params.epistemicStatus,
    timestamp: ts.normalized,
    origin_timestamp: ts.rawString,
    supporting_evidence: cleanSupporting,
    evidence_hash: evidenceHash,
    limitations: params.limitations,
  };
}

function buildExtractionCandidates(
  extraction: ApkExtractionOutput,
  warnings: EvidenceValidationWarning[],
): SanitizedEvidenceCandidate[] {
  const candidates: SanitizedEvidenceCandidate[] = [];

  if (extraction.certificate_info.verification_status === 'no_signing_metadata_found') {
    candidates.push(
      buildCandidate({
        scanId: extraction.scan_id,
        occurrenceIndex: 0,
        originFindingId: 'ext-missing-signing',
        category: 'apk_signing',
        indicator: 'missing_signing_metadata',
        title: 'No Signing Certificate Metadata Found',
        description:
          'Neither JAR v1 certificate files nor an APK Signing Block v2+ header was detected in the archive.',
        severity: 'medium',
        rawConfidence: undefined,
        sourceType: 'apk_extraction',
        evidenceSources: ['APK Archive (META-INF)'],
        detectionMethod: 'static_archive_inspection',
        epistemicStatus: 'static_indicator',
        rawTimestamp: null,
        supportingEvidence: extraction.certificate_info.warnings,
        limitations:
          'Unsigned APKs cannot be installed on standard Android devices without test/debug signing.',
        warnings,
      }),
    );
  } else {
    candidates.push(
      buildCandidate({
        scanId: extraction.scan_id,
        occurrenceIndex: 0,
        originFindingId: 'ext-signing-metadata',
        category: 'apk_signing',
        indicator: 'signing_metadata_unverified',
        title: 'Signing Metadata Inspected (Cryptographically Unverified)',
        description:
          'APK signing metadata was located and hashed, but full cryptographic certificate chain verification was not performed.',
        severity: 'info',
        rawConfidence: undefined,
        sourceType: 'apk_extraction',
        evidenceSources:
          extraction.certificate_info.signing_files.length > 0
            ? extraction.certificate_info.signing_files
            : ['APK Signing Block v2+'],
        detectionMethod: 'static_archive_inspection',
        epistemicStatus: 'static_indicator',
        rawTimestamp: null,
        supportingEvidence: extraction.certificate_info.certificates.map(
          (c) => `${c.file_name} (sha256:${c.sha256_digest.slice(0, 16)}...)`,
        ),
        limitations:
          'Metadata inspection alone does not prove signature validity or developer trustworthiness.',
        warnings,
      }),
    );
  }

  if (extraction.target_sdk !== null && extraction.target_sdk < 29) {
    candidates.push(
      buildCandidate({
        scanId: extraction.scan_id,
        occurrenceIndex: 1,
        originFindingId: `ext-target-sdk-${extraction.target_sdk}`,
        category: 'apk_sdk_configuration',
        indicator: `target_sdk_${extraction.target_sdk}`,
        title: `Legacy Target SDK Level (${extraction.target_sdk})`,
        description: `Application targets Android API ${extraction.target_sdk}, predating modern scoped storage and background restriction defaults introduced in API 29+.`,
        severity: 'low',
        rawConfidence: undefined,
        sourceType: 'apk_extraction',
        evidenceSources: ['AndroidManifest.xml'],
        detectionMethod: 'static_manifest_inspection',
        epistemicStatus: 'static_indicator',
        rawTimestamp: null,
        supportingEvidence: [
          `minSdkVersion=${extraction.min_sdk ?? 'unknown'}`,
          `targetSdkVersion=${extraction.target_sdk}`,
        ],
        limitations: 'Legacy target SDK levels are common in older enterprise or legacy builds.',
        warnings,
      }),
    );
  }

  return candidates;
}

function sanitizeRawRecord(
  raw: unknown,
  index: number,
  scanId: string,
  defaultSourceType: EvidenceSourceType,
  warnings: EvidenceValidationWarning[],
): SanitizedEvidenceCandidate | null {
  const ref = `${defaultSourceType}[${index}]`;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    warnings.push({
      code: 'MALFORMED_RAW_FINDING',
      raw_reference: ref,
      message: 'Raw finding entry is not an object and could not be normalized.',
    });
    return null;
  }

  const obj = raw as Partial<AnalysisFinding> & Partial<ExternalThreatIntelFinding> & Record<string, unknown>;

  const originFindingId =
    typeof obj.finding_id === 'string' && obj.finding_id.trim().length > 0
      ? obj.finding_id.trim()
      : typeof obj.intel_id === 'string' && obj.intel_id.trim().length > 0
        ? obj.intel_id.trim()
        : `raw-${defaultSourceType}-${index}`;

  const category =
    typeof obj.category === 'string' && obj.category.trim().length > 0
      ? obj.category.trim()
      : (() => {
          warnings.push({
            code: 'MISSING_FIELD_RECOVERED',
            raw_reference: originFindingId,
            message: 'Missing "category"; defaulted to "uncategorized".',
          });
          return 'uncategorized';
        })();

  const title =
    typeof obj.title === 'string' && obj.title.trim().length > 0
      ? obj.title.trim()
      : (() => {
          warnings.push({
            code: 'MISSING_FIELD_RECOVERED',
            raw_reference: originFindingId,
            message: 'Missing "title"; recovered deterministic fallback label.',
          });
          return `Recovered ${category} evidence (${originFindingId})`;
        })();

  const indicator =
    typeof obj.indicator === 'string' && obj.indicator.trim().length > 0
      ? obj.indicator.trim()
      : originFindingId;

  const description =
    typeof obj.description === 'string' && obj.description.trim().length > 0
      ? obj.description.trim()
      : (() => {
          warnings.push({
            code: 'MISSING_FIELD_RECOVERED',
            raw_reference: originFindingId,
            message: 'Missing "description"; preserved indicator metadata.',
          });
          return `Normalized evidence record for ${title}.`;
        })();

  const severity = validateAndCoerceSeverity(obj.severity, originFindingId, warnings);

  const rawEvidenceArray = Array.isArray(obj.evidence)
    ? obj.evidence.map((e) => String(e))
    : obj.evidence !== undefined && obj.evidence !== null
      ? (() => {
          warnings.push({
            code: 'MALFORMED_EVIDENCE_FIELD',
            raw_reference: originFindingId,
            message: '"evidence" was not an array; coerced to single string item.',
          });
          return [String(obj.evidence)];
        })()
      : [];

  let evidenceSources: string[] = [];
  if (Array.isArray(obj.evidence_sources)) {
    evidenceSources = obj.evidence_sources.map((s) => String(s));
  } else if (typeof obj.source_file === 'string' && obj.source_file.trim()) {
    evidenceSources = [obj.source_file.trim()];
  } else if (typeof obj.source_name === 'string' && obj.source_name.trim()) {
    evidenceSources = [obj.source_name.trim()];
  } else {
    evidenceSources = [defaultSourceType];
  }

  const detectionMethod: DetectionMethod =
    typeof obj.detection_method === 'string' && obj.detection_method.trim().length > 0
      ? (obj.detection_method as DetectionMethod)
      : defaultSourceType === 'external_threat_intelligence'
        ? 'external_threat_intel_lookup'
        : defaultSourceType === 'dynamic_analysis'
          ? 'imported_dynamic_report'
          : 'malformed_input_fallback';

  const defaultEpistemic: EpistemicStatus =
    defaultSourceType === 'external_threat_intelligence'
      ? 'external_threat_intelligence'
      : defaultSourceType === 'dynamic_analysis'
        ? 'observed_behaviour'
        : 'static_indicator';

  const epistemicStatus: EpistemicStatus =
    typeof obj.epistemic_status === 'string' &&
    VALID_EPISTEMIC_STATUSES.has(obj.epistemic_status as EpistemicStatus)
      ? (obj.epistemic_status as EpistemicStatus)
      : defaultEpistemic;

  const limitations =
    typeof obj.limitations === 'string' && obj.limitations.trim().length > 0
      ? obj.limitations.trim()
      : 'Limitations metadata was missing from raw input and recovered during normalization.';

  const observationOrigin =
    typeof obj.observation_origin === 'string' ? obj.observation_origin : undefined;

  return buildCandidate({
    scanId,
    occurrenceIndex: index,
    originFindingId,
    category,
    indicator,
    title,
    description,
    severity,
    rawConfidence: obj.confidence,
    sourceType: defaultSourceType,
    evidenceSources,
    detectionMethod,
    epistemicStatus,
    rawTimestamp: obj.timestamp ?? null,
    supportingEvidence: rawEvidenceArray,
    limitations,
    observationOrigin,
    warnings,
  });
}

function deduplicateCandidates(
  scanId: string,
  candidates: SanitizedEvidenceCandidate[],
): NormalizedEvidenceItem[] {
  const mergedMap = new Map<string, NormalizedEvidenceItem>();

  for (const item of candidates) {
    // Never merge across: different source_type, different source_file (e.g. classes.dex vs classes2.dex),
    // different timestamps, or different underlying evidence hashes.
    const dedupKey = [
      item.source_type,
      item.category.toLowerCase(),
      item.title.trim().toLowerCase(),
      (item.source_file ?? '').toLowerCase(),
      item.timestamp ?? 'NO_TS',
      item.evidence_hash,
    ].join('|');

    const refRecord: RawEvidenceReference = {
      raw_id: item.raw_id,
      source_type: item.source_type,
      source_file: item.source_file,
      origin_finding_id: item.origin_finding_id,
      origin_timestamp: item.origin_timestamp,
      evidence_hash: item.evidence_hash,
    };

    const existing = mergedMap.get(dedupKey);
    if (!existing) {
      const evidenceId = sha256Hex(`${scanId}|${dedupKey}`).slice(0, 16);
      mergedMap.set(dedupKey, {
        evidence_id: evidenceId,
        scan_id: scanId,
        schema_version: EVIDENCE_SCHEMA_VERSION,
        category: item.category,
        indicator: item.indicator,
        title: item.title,
        description: item.description,
        severity: item.severity,
        severity_basis: item.severity_basis,
        confidence: item.confidence,
        confidence_basis: item.confidence_basis,
        source_type: item.source_type,
        source_file: item.source_file,
        source_layer: item.source_type,
        evidence_sources: item.evidence_sources,
        detection_method: item.detection_method,
        epistemic_status: item.epistemic_status,
        timestamp: item.timestamp,
        raw_evidence_reference: [refRecord],
        related_evidence_ids: [],
        supporting_evidence: item.supporting_evidence,
        limitations: item.limitations,
        deduplicated_count: 1,
      });
    } else {
      if (SEVERITY_RANK[item.severity] > SEVERITY_RANK[existing.severity]) {
        existing.severity = item.severity;
      }
      existing.confidence = Number(Math.max(existing.confidence, item.confidence).toFixed(2));
      existing.evidence_sources = Array.from(
        new Set([...existing.evidence_sources, ...item.evidence_sources]),
      );
      existing.raw_evidence_reference.push(refRecord);
      existing.deduplicated_count += 1;
    }
  }

  return Array.from(mergedMap.values());
}

function linkCorrelatedEvidence(
  scanId: string,
  items: NormalizedEvidenceItem[],
  extraction: ApkExtractionOutput,
): { allItems: NormalizedEvidenceItem[]; correlationCount: number } {
  const byId = new Map<string, NormalizedEvidenceItem>();
  for (const item of items) {
    byId.set(item.evidence_id, item);
  }

  const linkBidirectional = (a: NormalizedEvidenceItem, b: NormalizedEvidenceItem) => {
    if (a.evidence_id === b.evidence_id) return;
    if (!a.related_evidence_ids.includes(b.evidence_id)) {
      a.related_evidence_ids.push(b.evidence_id);
    }
    if (!b.related_evidence_ids.includes(a.evidence_id)) {
      b.related_evidence_ids.push(a.evidence_id);
    }
  };

  // Link existing static correlation items to their constituent static evidence items
  const smsEvidence = items.filter(
    (i) =>
      i.category === 'sensitive_api_sms' ||
      i.category === 'dynamic_sms_call' ||
      i.indicator.includes('sms') ||
      extraction.permissions.some((p) => p.includes('SMS')),
  );
  const networkEvidence = items.filter(
    (i) =>
      i.category === 'url_domain' ||
      i.category === 'sensitive_api_network' ||
      i.category === 'dynamic_network' ||
      i.category === 'dynamic_dns',
  );
  const dclEvidence = items.filter(
    (i) =>
      i.category === 'sensitive_api_dynamic_code_loading' ||
      i.indicator === 'obf-dynamic-code-loading',
  );
  const accEvidence = items.filter(
    (i) =>
      i.category === 'sensitive_api_accessibility' ||
      i.category === 'dynamic_accessibility' ||
      i.indicator === 'perm-combo-accessibility-control',
  );
  const threatIntelEvidence = items.filter(
    (i) => i.source_type === 'external_threat_intelligence',
  );

  for (const corr of items.filter((i) => i.category === 'correlated_capability')) {
    if (corr.indicator.includes('sms')) {
      for (const peer of [...smsEvidence, ...networkEvidence]) linkBidirectional(corr, peer);
    } else if (corr.indicator.includes('dynamic')) {
      for (const peer of [...dclEvidence, ...networkEvidence]) linkBidirectional(corr, peer);
    } else if (corr.indicator.includes('accessibility')) {
      for (const peer of [...accEvidence, ...networkEvidence]) linkBidirectional(corr, peer);
    }
  }

  // Create dedicated cross-layer correlation records if multiple independent evidence items align
  const createdCorrelations: NormalizedEvidenceItem[] = [];
  const createChainRecord = (params: {
    chainKey: string;
    title: string;
    description: string;
    severity: EvidenceSeverity;
    peers: NormalizedEvidenceItem[];
    limitations: string;
  }) => {
    const uniquePeers = Array.from(new Set(params.peers)).filter(
      (p) => p.category !== 'correlated_capability' && p.category !== 'evidence_correlation_chain',
    );
    if (uniquePeers.length < 2) return;

    const supporting = uniquePeers
      .map((p) => `[${p.source_type}] ${p.title}`)
      .sort();
    const evidenceHash = sha256Hex(supporting.join('\n')).slice(0, 16);
    const dedupKey = `static_analysis|evidence_correlation_chain|${params.chainKey}|multi_evidence|NO_TS|${evidenceHash}`;
    const corrId = sha256Hex(`${scanId}|${dedupKey}`).slice(0, 16);

    if (byId.has(corrId)) return;

    const derivedConf = Math.min(0.93, 0.78 + Math.min(0.15, uniquePeers.length * 0.03));
    const corrItem: NormalizedEvidenceItem = {
      evidence_id: corrId,
      scan_id: scanId,
      schema_version: EVIDENCE_SCHEMA_VERSION,
      category: 'evidence_correlation_chain',
      indicator: params.chainKey,
      title: params.title,
      description: params.description,
      severity: params.severity,
      severity_basis: buildSeverityBasis(
        'static_analysis',
        'cross_layer_correlation',
        'heuristic_suspicion',
      ),
      confidence: Number(derivedConf.toFixed(2)),
      confidence_basis: `Derived from ${uniquePeers.length} corroborated evidence record(s) across ${
        new Set(uniquePeers.map((p) => p.source_type)).size
      } source type(s).`,
      source_type: 'static_analysis',
      source_file: resolveCanonicalSourceFile(
        uniquePeers.flatMap((p) => p.evidence_sources),
      ),
      source_layer: 'static_analysis',
      evidence_sources: Array.from(
        new Set(uniquePeers.flatMap((p) => p.evidence_sources)),
      ),
      detection_method: 'cross_layer_correlation',
      epistemic_status: 'heuristic_suspicion',
      timestamp: null,
      raw_evidence_reference: uniquePeers.flatMap((p) => p.raw_evidence_reference),
      related_evidence_ids: [],
      supporting_evidence: supporting,
      limitations: params.limitations,
      deduplicated_count: 1,
    };

    for (const peer of uniquePeers) {
      linkBidirectional(corrItem, peer);
    }
    byId.set(corrId, corrItem);
    createdCorrelations.push(corrItem);
  };

  // 1. Cross-layer SMS + Network chain
  const smsApiOrDyn = items.filter(
    (i) => i.category === 'sensitive_api_sms' || i.category === 'dynamic_sms_call',
  );
  const permSmsOrNet = items.filter(
    (i) =>
      i.indicator === 'perm-combo-sms-network' ||
      i.indicator === 'perm-combo-single-sms-network' ||
      i.indicator === 'perm-summary-dangerous',
  );
  if (smsApiOrDyn.length > 0 && (networkEvidence.length > 0 || permSmsOrNet.length > 0)) {
    createChainRecord({
      chainKey: 'corr-chain-sms-network-exfiltration',
      title: 'Correlated SMS Access & Network Communication Chain',
      description:
        'Links manifest SMS permissions, DEX SMS API indicators, and network/runtime indicators while preserving each original record.',
      severity: smsApiOrDyn.some((i) => i.source_type === 'dynamic_analysis') ? 'high' : 'medium',
      peers: [...smsApiOrDyn, ...permSmsOrNet, ...networkEvidence],
      limitations:
        'Correlation highlights structural/behavioral overlap across evidence layers; legitimate OTP autofill apps can exhibit static overlap.',
    });
  }

  // 2. Dynamic execution / static-to-dynamic corroboration chain
  const dynamicItems = items.filter((i) => i.source_type === 'dynamic_analysis');
  const staticNetworkOrDcl = items.filter(
    (i) =>
      i.source_type === 'static_analysis' &&
      (i.category === 'url_domain' ||
        i.category === 'sensitive_api_dynamic_code_loading' ||
        i.category === 'sensitive_api_sms'),
  );
  if (dynamicItems.length > 0 && staticNetworkOrDcl.length > 0) {
    createChainRecord({
      chainKey: 'corr-chain-static-dynamic-corroboration',
      title: 'Static Capability Corroborated by Dynamic Runtime Telemetry',
      description:
        'Links static DEX/manifest indicators with imported runtime sandbox observations in the same scan.',
      severity: dynamicItems.some((d) => d.severity === 'high' || d.severity === 'critical')
        ? 'high'
        : 'medium',
      peers: [...dynamicItems, ...staticNetworkOrDcl],
      limitations:
        'Runtime events come from imported dynamic reports and corroborate static indicators only within the observed sandbox run.',
    });
  }

  // 3. External threat intelligence link chain (if present)
  if (threatIntelEvidence.length > 0 && items.length > threatIntelEvidence.length) {
    const matchingStaticOrDyn = items.filter(
      (i) =>
        i.source_type !== 'external_threat_intelligence' &&
        (i.category === 'url_domain' || i.category === 'dynamic_network' || i.category === 'apk_signing'),
    );
    if (matchingStaticOrDyn.length > 0) {
      createChainRecord({
        chainKey: 'corr-chain-external-threat-intel',
        title: 'External Threat Intelligence Linked to Observed App Indicators',
        description:
          'Connects external threat intelligence matches with extracted APK or runtime indicators without merging epistemic statuses.',
        severity: 'high',
        peers: [...threatIntelEvidence, ...matchingStaticOrDyn],
        limitations:
          'External threat intelligence reputations reflect historical third-party feed reports and require analyst confirmation.',
      });
    }
  }

  for (const item of byId.values()) {
    item.related_evidence_ids.sort();
  }

  const allItems = Array.from(byId.values());
  const correlationCount = allItems.filter(
    (i) => i.category === 'correlated_capability' || i.category === 'evidence_correlation_chain',
  ).length;

  return { allItems, correlationCount };
}

export function normalizeEvidence(params: NormalizeEvidenceParams): NormalizedEvidenceBundle {
  const {
    extraction,
    staticAnalysis,
    dynamicAnalysis,
    threatIntelFindings = [],
    rawAdditionalFindings = [],
    normalizedAt,
  } = params;

  const warnings: EvidenceValidationWarning[] = [];

  const staticCandidates: SanitizedEvidenceCandidate[] = [];
  staticAnalysis.findings.forEach((f, idx) => {
    const sanitized = sanitizeRawRecord(f, idx, extraction.scan_id, 'static_analysis', warnings);
    if (sanitized) staticCandidates.push(sanitized);
  });

  const dynamicCandidates: SanitizedEvidenceCandidate[] = [];
  if (dynamicAnalysis.dynamic_analysis_status === 'imported') {
    dynamicAnalysis.findings.forEach((f, idx) => {
      const obs = dynamicAnalysis.observations[idx];
      const enriched = obs
        ? { ...f, indicator: obs.indicator, observation_origin: obs.observation_origin }
        : f;
      const sanitized = sanitizeRawRecord(
        enriched,
        idx,
        extraction.scan_id,
        'dynamic_analysis',
        warnings,
      );
      if (sanitized) dynamicCandidates.push(sanitized);
    });
  }

  const threatIntelCandidates: SanitizedEvidenceCandidate[] = [];
  threatIntelFindings.forEach((raw, idx) => {
    const sanitized = sanitizeRawRecord(
      raw,
      idx,
      extraction.scan_id,
      'external_threat_intelligence',
      warnings,
    );
    if (sanitized) threatIntelCandidates.push(sanitized);
  });

  const additionalCandidates: SanitizedEvidenceCandidate[] = [];
  rawAdditionalFindings.forEach((raw, idx) => {
    const sanitized = sanitizeRawRecord(
      raw,
      idx,
      extraction.scan_id,
      'static_analysis',
      warnings,
    );
    if (sanitized) additionalCandidates.push(sanitized);
  });

  const rawCandidates: SanitizedEvidenceCandidate[] = [
    ...buildExtractionCandidates(extraction, warnings),
    ...staticCandidates,
    ...dynamicCandidates,
    ...threatIntelCandidates,
    ...additionalCandidates,
  ];

  const dedupedItems = deduplicateCandidates(extraction.scan_id, rawCandidates);
  const { allItems, correlationCount } = linkCorrelatedEvidence(
    extraction.scan_id,
    dedupedItems,
    extraction,
  );

  const evidence = allItems.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const confDiff = b.confidence - a.confidence;
    if (confDiff !== 0) return confDiff;
    return a.evidence_id.localeCompare(b.evidence_id);
  });

  const countsBySeverity: Record<EvidenceSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const countsByLayer: Record<EvidenceSourceType, number> = {
    apk_extraction: 0,
    static_analysis: 0,
    dynamic_analysis: 0,
    external_threat_intelligence: 0,
  };
  const countsByEpistemic: Record<EpistemicStatus, number> = {
    static_indicator: 0,
    heuristic_suspicion: 0,
    observed_behaviour: 0,
    external_threat_intelligence: 0,
  };

  for (const e of evidence) {
    countsBySeverity[e.severity]++;
    countsByLayer[e.source_type]++;
    countsByEpistemic[e.epistemic_status]++;
  }

  const inputDigest = sha256Hex(
    JSON.stringify({
      schema_version: EVIDENCE_SCHEMA_VERSION,
      scan_id: extraction.scan_id,
      raw_ids: rawCandidates.map((c) => c.raw_id),
      evidence_ids: evidence.map((e) => e.evidence_id),
    }),
  );

  return {
    schema_version: EVIDENCE_SCHEMA_VERSION,
    scan_id: extraction.scan_id,
    input_digest: inputDigest,
    normalized_at: normalizedAt ?? new Date().toISOString(),
    total_raw_findings: rawCandidates.length,
    total_normalized_evidence: evidence.length,
    deduplicated_merged_count: rawCandidates.length - dedupedItems.length,
    correlation_records_count: correlationCount,
    counts_by_severity: countsBySeverity,
    counts_by_source_layer: countsByLayer,
    counts_by_epistemic_status: countsByEpistemic,
    validation_warnings: warnings,
    evidence,
  };
}
