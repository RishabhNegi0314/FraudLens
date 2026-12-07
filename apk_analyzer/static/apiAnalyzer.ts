import type { ApiIndicator } from '../types';
import type {
  AnalysisFinding,
  EvidenceSeverity,
  SensitiveApiAnalysisResult,
  SensitiveApiSummaryItem,
} from '../analysisTypes';

const CATEGORY_CONFIG: Record<
  string,
  { severity: EvidenceSeverity; confidence: number; interpretation: string }
> = {
  sms: {
    severity: 'medium',
    confidence: 0.8,
    interpretation:
      'SMS APIs appear in DEX bytecode; requires SMS permissions and runtime invocation to send or parse messages.',
  },
  telephony: {
    severity: 'low',
    confidence: 0.78,
    interpretation:
      'Telephony APIs are commonly used by analytics/attribution SDKs as well as tracking code.',
  },
  accessibility: {
    severity: 'medium',
    confidence: 0.82,
    interpretation:
      'AccessibilityService APIs enable UI automation and screen reading when explicitly enabled by the user.',
  },
  dynamic_code_loading: {
    severity: 'medium',
    confidence: 0.82,
    interpretation:
      'Dynamic DEX/class loader references can load external code at runtime; also used by multi-stage plugins or SDKs.',
  },
  reflection: {
    severity: 'low',
    confidence: 0.75,
    interpretation:
      'Java reflection is widely used by frameworks, serialization libraries, and obfuscated callers.',
  },
  execution: {
    severity: 'medium',
    confidence: 0.78,
    interpretation:
      'Process or native library loading APIs detected; commonly used for root checks or native codecs.',
  },
  webview: {
    severity: 'low',
    confidence: 0.76,
    interpretation:
      'WebView or JavaScript bridge references detected; requires audit of exposed bridge methods and loaded origins.',
  },
  file_system: {
    severity: 'info',
    confidence: 0.85,
    interpretation:
      'Standard file or external storage I/O references present in DEX bytecode.',
  },
  network: {
    severity: 'info',
    confidence: 0.9,
    interpretation: 'Standard HTTP/socket networking APIs present in DEX bytecode.',
  },
  crypto: {
    severity: 'info',
    confidence: 0.88,
    interpretation: 'Standard cryptographic cipher APIs present in DEX bytecode.',
  },
};

export function analyzeSensitiveApis(apiIndicators: ApiIndicator[]): {
  result: SensitiveApiAnalysisResult;
  findings: AnalysisFinding[];
} {
  const items: SensitiveApiSummaryItem[] = [];
  const categoriesDetected = new Set<string>();
  const byCategory = new Map<string, ApiIndicator[]>();

  for (const api of apiIndicators) {
    const cfg = CATEGORY_CONFIG[api.category] ?? {
      severity: 'info' as EvidenceSeverity,
      confidence: 0.7,
      interpretation: 'Sensitive API string pattern identified in DEX string pool.',
    };
    categoriesDetected.add(api.category);

    items.push({
      category: api.category,
      indicator: api.indicator,
      matched_string: api.matched_string,
      source: api.source,
      severity: cfg.severity,
      interpretation: cfg.interpretation,
    });

    const list = byCategory.get(api.category) ?? [];
    list.push(api);
    byCategory.set(api.category, list);
  }

  const findings: AnalysisFinding[] = [];
  for (const [category, matches] of byCategory.entries()) {
    const cfg = CATEGORY_CONFIG[category] ?? {
      severity: 'info' as EvidenceSeverity,
      confidence: 0.7,
      interpretation: 'API reference detected in DEX strings.',
    };
    const uniqueSources = Array.from(new Set(matches.map((m) => m.source)));
    findings.push({
      finding_id: `api-${category}`,
      category: `sensitive_api_${category}`,
      title: `${matches[0].indicator} References (${matches.length})`,
      description: `${cfg.interpretation} Observed ${matches.length} reference(s) across ${uniqueSources.join(', ')}.`,
      severity: cfg.severity,
      confidence: cfg.confidence,
      evidence: matches.map((m) => `${m.matched_string} [${m.source}]`),
      evidence_sources: uniqueSources,
      detection_method: 'static_dex_reference',
      epistemic_status: 'static_indicator',
      limitations:
        'DEX string matching confirms symbol presence in bytecode (including third-party SDKs), not whether the code path executes at runtime.',
    });
  }

  return {
    result: {
      total_indicators: items.length,
      categories_detected: Array.from(categoriesDetected),
      items,
    },
    findings,
  };
}
