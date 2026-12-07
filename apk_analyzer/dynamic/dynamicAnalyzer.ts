import crypto from 'node:crypto';
import type {
  AnalysisFinding,
  DynamicAnalysisResult,
  DynamicObservation,
  DynamicObservationCategory,
  DynamicObservationOrigin,
  EvidenceSeverity,
} from '../analysisTypes';

export class DynamicReportValidationError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = 'DynamicReportValidationError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export function createUnavailableDynamicAnalysis(reason?: string): DynamicAnalysisResult {
  return {
    dynamic_analysis_status: 'unavailable',
    source_tool: null,
    imported_at: null,
    report_timestamp: null,
    reason:
      reason ??
      'No dynamic sandbox report imported. Live Android emulator / MobSF Docker execution is unavailable in this environment.',
    counts_by_category: {
      network: 0,
      dns: 0,
      file: 0,
      process: 0,
      sms_call: 0,
      accessibility: 0,
      runtime_other: 0,
    },
    observations: [],
    findings: [],
  };
}

const SECTION_MAPPING: Array<{
  keys: string[];
  category: DynamicObservationCategory;
  defaultSeverity: EvidenceSeverity;
}> = [
  {
    keys: ['network_requests', 'network_calls', 'http_requests', 'urls', 'domains'],
    category: 'network',
    defaultSeverity: 'low',
  },
  {
    keys: ['dns_queries', 'dns_lookups', 'dns'],
    category: 'dns',
    defaultSeverity: 'info',
  },
  {
    keys: ['file_activity', 'file_operations', 'files_accessed', 'files'],
    category: 'file',
    defaultSeverity: 'info',
  },
  {
    keys: ['process_activity', 'processes', 'syscalls'],
    category: 'process',
    defaultSeverity: 'low',
  },
  {
    keys: ['sms_call_activity', 'sms_activity', 'call_activity', 'sms', 'calls'],
    category: 'sms_call',
    defaultSeverity: 'high',
  },
  {
    keys: ['accessibility_activity', 'accessibility_events', 'accessibility'],
    category: 'accessibility',
    defaultSeverity: 'high',
  },
];

const VALID_SEVERITIES = new Set<EvidenceSeverity>([
  'info',
  'low',
  'medium',
  'high',
  'critical',
]);

function normalizeSeverity(raw: unknown, fallback: EvidenceSeverity): EvidenceSeverity {
  if (typeof raw === 'string') {
    const lower = raw.toLowerCase() as EvidenceSeverity;
    if (VALID_SEVERITIES.has(lower)) return lower;
  }
  return fallback;
}

function normalizeTimestamp(raw: unknown, fallback: string | null): string | null {
  if (typeof raw === 'string' && raw.trim().length > 0) {
    const parsed = Date.parse(raw);
    if (!Number.isNaN(parsed)) return new Date(parsed).toISOString();
    return raw.trim();
  }
  return fallback;
}

function summarizeRawEntry(
  entry: unknown,
  category: DynamicObservationCategory,
): { indicator: string; description: string; severityHint?: EvidenceSeverity } {
  if (typeof entry === 'string') {
    return {
      indicator: entry.slice(0, 120),
      description: `Imported ${category} observation: ${entry}`,
    };
  }

  if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
    const obj = entry as Record<string, unknown>;
    const candidateIndicator =
      obj.indicator ??
      obj.url ??
      obj.domain ??
      obj.host ??
      obj.query ??
      obj.path ??
      obj.file ??
      obj.process ??
      obj.command ??
      obj.action ??
      obj.event ??
      obj.type;
    const indicator =
      typeof candidateIndicator === 'string' && candidateIndicator.trim().length > 0
        ? candidateIndicator.trim().slice(0, 160)
        : `${category}_event`;

    const descCandidate = obj.description ?? obj.details ?? obj.summary ?? obj.message;
    const description =
      typeof descCandidate === 'string' && descCandidate.trim().length > 0
        ? descCandidate.trim()
        : `Imported runtime ${category} record (${indicator}).`;

    let severityHint: EvidenceSeverity | undefined;
    if (
      typeof obj.url === 'string' &&
      /^http:\/\/\d+\.\d+\.\d+\.\d+/i.test(obj.url)
    ) {
      severityHint = 'high';
    } else if (
      typeof obj.command === 'string' &&
      /\b(su|pm\s+install|chmod\s+777)\b/i.test(obj.command)
    ) {
      severityHint = 'high';
    }

    return { indicator, description, severityHint };
  }

  throw new DynamicReportValidationError(
    'MALFORMED_DYNAMIC_ENTRY',
    `Dynamic observation entry in "${category}" must be a string or JSON object.`,
  );
}

export function importDynamicReport(rawPayload: unknown): DynamicAnalysisResult {
  if (!rawPayload || typeof rawPayload !== 'object' || Array.isArray(rawPayload)) {
    throw new DynamicReportValidationError(
      'INVALID_DYNAMIC_REPORT',
      'Dynamic report payload must be a valid JSON object.',
    );
  }

  const payload = rawPayload as Record<string, unknown>;
  const sourceTool =
    typeof payload.source_tool === 'string' && payload.source_tool.trim().length > 0
      ? payload.source_tool.trim()
      : typeof payload.tool === 'string' && payload.tool.trim().length > 0
        ? payload.tool.trim()
        : typeof payload.scanner === 'string' && payload.scanner.trim().length > 0
          ? payload.scanner.trim()
          : 'imported_sandbox_json';

  const reportTimestamp = normalizeTimestamp(
    payload.captured_at ?? payload.report_timestamp ?? payload.timestamp,
    null,
  );

  const observations: DynamicObservation[] = [];
  const countsByCategory: Record<DynamicObservationCategory, number> = {
    network: 0,
    dns: 0,
    file: 0,
    process: 0,
    sms_call: 0,
    accessibility: 0,
    runtime_other: 0,
  };

  let recognizedSectionCount = 0;

  // 1. Typed MobSF / FraudLens sections
  for (const mapping of SECTION_MAPPING) {
    for (const key of mapping.keys) {
      if (!(key in payload) || payload[key] === undefined || payload[key] === null) {
        continue;
      }
      recognizedSectionCount++;
      const sectionVal = payload[key];
      if (!Array.isArray(sectionVal)) {
        throw new DynamicReportValidationError(
          'MALFORMED_DYNAMIC_SECTION',
          `Field "${key}" in dynamic report must be an array.`,
        );
      }

      for (const entry of sectionVal) {
        const summarized = summarizeRawEntry(entry, mapping.category);
        const obj =
          entry && typeof entry === 'object' && !Array.isArray(entry)
            ? (entry as Record<string, unknown>)
            : {};

        const origin: DynamicObservationOrigin =
          obj.observation_origin === 'directly_observed'
            ? 'directly_observed'
            : 'imported';

        const severity = normalizeSeverity(
          obj.severity,
          summarized.severityHint ?? mapping.defaultSeverity,
        );

        const confidence =
          typeof obj.confidence === 'number' &&
          obj.confidence >= 0 &&
          obj.confidence <= 1
            ? obj.confidence
            : 0.85;

        const ts = normalizeTimestamp(obj.timestamp ?? obj.time, reportTimestamp);

        observations.push({
          observation_id: crypto.randomUUID(),
          category: mapping.category,
          indicator: summarized.indicator,
          description: summarized.description,
          severity,
          confidence,
          observation_origin: origin,
          source: `${sourceTool}:${key}`,
          timestamp: ts,
          raw_data: entry,
        });
        countsByCategory[mapping.category]++;
      }
    }
  }

  // 2. Unified observations array if provided
  if ('observations' in payload && payload.observations !== undefined) {
    recognizedSectionCount++;
    if (!Array.isArray(payload.observations)) {
      throw new DynamicReportValidationError(
        'MALFORMED_DYNAMIC_SECTION',
        'Field "observations" in dynamic report must be an array.',
      );
    }
    for (const entry of payload.observations) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        throw new DynamicReportValidationError(
          'MALFORMED_DYNAMIC_ENTRY',
          'Each item in "observations" must be an object.',
        );
      }
      const obj = entry as Record<string, unknown>;
      const rawCat = typeof obj.category === 'string' ? obj.category.toLowerCase() : 'runtime_other';
      const category: DynamicObservationCategory =
        rawCat in countsByCategory
          ? (rawCat as DynamicObservationCategory)
          : 'runtime_other';
      const indicator =
        typeof obj.indicator === 'string' && obj.indicator.trim().length > 0
          ? obj.indicator.trim()
          : `${category}_observation`;
      const description =
        typeof obj.description === 'string' && obj.description.trim().length > 0
          ? obj.description.trim()
          : `Imported runtime observation (${indicator}).`;

      observations.push({
        observation_id: crypto.randomUUID(),
        category,
        indicator,
        description,
        severity: normalizeSeverity(obj.severity, 'low'),
        confidence:
          typeof obj.confidence === 'number' &&
          obj.confidence >= 0 &&
          obj.confidence <= 1
            ? obj.confidence
            : 0.85,
        observation_origin:
          obj.observation_origin === 'directly_observed'
            ? 'directly_observed'
            : 'imported',
        source:
          typeof obj.source === 'string' && obj.source.trim().length > 0
            ? obj.source.trim()
            : `${sourceTool}:observations`,
        timestamp: normalizeTimestamp(obj.timestamp, reportTimestamp),
        raw_data: entry,
      });
      countsByCategory[category]++;
    }
  }

  if (recognizedSectionCount === 0) {
    throw new DynamicReportValidationError(
      'UNRECOGNIZED_DYNAMIC_REPORT',
      'Dynamic report JSON does not contain any recognized runtime analysis sections (e.g., network_requests, dns_queries, file_activity, process_activity, sms_call_activity, accessibility_activity, or observations).',
    );
  }

  // Group normalized observations into AnalysisFinding entries
  const findings: AnalysisFinding[] = observations.map((obs) => ({
    finding_id: `dyn-${obs.observation_id.slice(0, 8)}`,
    category: `dynamic_${obs.category}`,
    title: `Runtime ${obs.category.replace('_', '/')} event: ${obs.indicator}`,
    description: obs.description,
    severity: obs.severity,
    confidence: obs.confidence,
    evidence: [obs.indicator],
    evidence_sources: [obs.source],
    detection_method: 'imported_dynamic_report',
    epistemic_status: 'observed_behaviour',
    limitations: `Imported from external runtime report (${obs.source}); observation origin is "${obs.observation_origin}".`,
    ...(obs.timestamp ? { timestamp: obs.timestamp } : {}),
  }));

  return {
    dynamic_analysis_status: 'imported',
    source_tool: sourceTool,
    imported_at: new Date().toISOString(),
    report_timestamp: reportTimestamp,
    reason: `Imported ${observations.length} normalized runtime observation(s) from ${sourceTool}.`,
    counts_by_category: countsByCategory,
    observations,
    findings,
  };
}
