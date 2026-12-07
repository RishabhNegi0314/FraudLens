import crypto from 'node:crypto';
import type {
  NormalizedEvidenceBundle,
  NormalizedEvidenceItem,
} from '../apk_analyzer/analysisTypes';

export const RAG_CONTEXT_VERSION = '4.0' as const;

export interface RagThreatQuery {
  query_id: string;
  priority: 'high' | 'medium' | 'low';
  topic: string;
  query_text: string;
  target_knowledge_domains: string[];
  source_evidence_ids: string[];
  epistemic_filter: string[];
  rationale: string;
}

export interface RagQueryContextBundle {
  rag_context_version: typeof RAG_CONTEXT_VERSION;
  scan_id: string;
  evidence_schema_version: string;
  generated_at: string;
  total_queries: number;
  queries: RagThreatQuery[];
}

function makeQueryId(scanId: string, topic: string, evidenceIds: string[]): string {
  return crypto
    .createHash('sha256')
    .update(`${scanId}|${topic}|${evidenceIds.slice().sort().join(',')}`)
    .digest('hex')
    .slice(0, 16);
}

function collectIds(items: NormalizedEvidenceItem[]): string[] {
  return Array.from(new Set(items.map((i) => i.evidence_id))).sort();
}

export function buildRagThreatQueries(
  bundle: NormalizedEvidenceBundle,
  options?: { packageName?: string | null },
): RagQueryContextBundle {
  const items = Array.isArray(bundle.evidence) ? bundle.evidence : [];
  const queries: RagThreatQuery[] = [];
  const pkgHint = options?.packageName ? ` (package ${options.packageName})` : '';

  // 1. SMS / OTP interception & network transmission query
  const smsMatches = items.filter(
    (i) =>
      i.category === 'sensitive_api_sms' ||
      i.category === 'dynamic_sms_call' ||
      i.indicator.includes('sms') ||
      i.supporting_evidence.some((s) => /SMS/i.test(s)),
  );
  if (smsMatches.length > 0) {
    const ids = collectIds(smsMatches);
    const hasHigh = smsMatches.some(
      (i) => i.severity === 'high' || i.severity === 'critical',
    );
    queries.push({
      query_id: makeQueryId(bundle.scan_id, 'sms_otp_interception', ids),
      priority: hasHigh ? 'high' : 'medium',
      topic: 'sms_otp_interception',
      query_text: `Android banking trojan or SMS stealer patterns combining SMS permissions, SmsManager APIs, and network exfiltration${pkgHint}`,
      target_knowledge_domains: [
        'android_malware_families',
        'sms_fraud_ttps',
        'mitre_mobile_attack',
      ],
      source_evidence_ids: ids,
      epistemic_filter: Array.from(new Set(smsMatches.map((i) => i.epistemic_status))).sort(),
      rationale:
        'Normalized evidence includes SMS capability or runtime SMS activity indicators requiring comparison against benign OTP autofill vs SMS exfiltration TTPs.',
    });
  }

  // 2. Dynamic code loading & reflection dropper query
  const dclMatches = items.filter(
    (i) =>
      i.category === 'sensitive_api_dynamic_code_loading' ||
      i.indicator === 'obf-dynamic-code-loading' ||
      i.indicator === 'corr-dynamic-payload-loading',
  );
  if (dclMatches.length > 0) {
    const ids = collectIds(dclMatches);
    queries.push({
      query_id: makeQueryId(bundle.scan_id, 'dynamic_code_loading_dropper', ids),
      priority: dclMatches.some((i) => i.severity === 'high') ? 'high' : 'medium',
      topic: 'dynamic_code_loading_dropper',
      query_text:
        'Android malware dropper techniques using DexClassLoader, InMemoryDexClassLoader, and secondary payload fetching over HTTP/IP endpoints',
      target_knowledge_domains: [
        'dropper_loaders',
        'evasion_techniques',
        'mitre_mobile_attack',
      ],
      source_evidence_ids: ids,
      epistemic_filter: Array.from(new Set(dclMatches.map((i) => i.epistemic_status))).sort(),
      rationale:
        'Dynamic DEX class loading indicators detected; retrieve threat context distinguishing multidex/SDK loaders from staged malware droppers.',
    });
  }

  // 3. Accessibility service & overlay abuse query
  const accMatches = items.filter(
    (i) =>
      i.category === 'sensitive_api_accessibility' ||
      i.category === 'dynamic_accessibility' ||
      i.indicator.includes('accessibility'),
  );
  if (accMatches.length > 0) {
    const ids = collectIds(accMatches);
    queries.push({
      query_id: makeQueryId(bundle.scan_id, 'accessibility_overlay_abuse', ids),
      priority: accMatches.some((i) => i.severity === 'high') ? 'high' : 'medium',
      topic: 'accessibility_overlay_abuse',
      query_text:
        'Android AccessibilityService and SYSTEM_ALERT_WINDOW overlay abuse for credential harvesting and automated fraudulent transactions',
      target_knowledge_domains: [
        'accessibility_trojans',
        'overlay_attacks',
        'mitre_mobile_attack',
      ],
      source_evidence_ids: ids,
      epistemic_filter: Array.from(new Set(accMatches.map((i) => i.epistemic_status))).sort(),
      rationale:
        'Accessibility automation or permission signals observed; retrieve behavioral indicators separating assistive tools from UI-hijacking malware.',
    });
  }

  // 4. Network endpoint heuristics (IP literal / .onion / cleartext)
  const urlMatches = items.filter(
    (i) =>
      i.category === 'url_domain' ||
      i.category === 'dynamic_network' ||
      i.category === 'dynamic_dns',
  );
  if (urlMatches.length > 0) {
    const ids = collectIds(urlMatches);
    const hasIpOrOnion = urlMatches.some(
      (i) =>
        i.indicator === 'url-ip-literal-endpoints' ||
        i.indicator === 'url-onion-strings' ||
        i.severity === 'high',
    );
    queries.push({
      query_id: makeQueryId(bundle.scan_id, 'network_endpoint_heuristics', ids),
      priority: hasIpOrOnion ? 'high' : 'low',
      topic: 'network_endpoint_heuristics',
      query_text:
        'Android C2 infrastructure indicators: hardcoded raw IPv4 URLs, binary payload downloads, cleartext HTTP, and Tor hidden service endpoints',
      target_knowledge_domains: ['c2_infrastructure', 'ioc_patterns', 'network_security'],
      source_evidence_ids: ids,
      epistemic_filter: Array.from(new Set(urlMatches.map((i) => i.epistemic_status))).sort(),
      rationale:
        'Static URL indicators or runtime network observations present; retrieve network threat context and false-positive criteria.',
    });
  }

  // 5. Exported IPC component exposure query
  const ipcMatches = items.filter((i) => i.category === 'component_exposure');
  if (ipcMatches.length > 0) {
    const ids = collectIds(ipcMatches);
    queries.push({
      query_id: makeQueryId(bundle.scan_id, 'exported_component_ipc_risk', ids),
      priority: ipcMatches.some((i) => i.severity === 'medium' || i.severity === 'high')
        ? 'medium'
        : 'low',
      topic: 'exported_component_ipc_risk',
      query_text:
        'Android exported service, broadcast receiver, and content provider vulnerabilities without explicit manifest permissions (MASVS-PLATFORM)',
      target_knowledge_domains: ['owasp_masvs', 'android_ipc_security'],
      source_evidence_ids: ids,
      epistemic_filter: Array.from(new Set(ipcMatches.map((i) => i.epistemic_status))).sort(),
      rationale:
        'Exported application components require OWASP MASVS IPC exposure guidance.',
    });
  }

  // 6. Baseline APK posture query if no specialized triggers matched
  if (queries.length === 0 && items.length > 0) {
    const ids = collectIds(items);
    queries.push({
      query_id: makeQueryId(bundle.scan_id, 'baseline_apk_security_posture', ids),
      priority: 'low',
      topic: 'baseline_apk_security_posture',
      query_text: `Android APK signing metadata verification and baseline manifest hardening checklist${pkgHint}`,
      target_knowledge_domains: ['owasp_masvs', 'android_signing_security'],
      source_evidence_ids: ids,
      epistemic_filter: Array.from(new Set(items.map((i) => i.epistemic_status))).sort(),
      rationale:
        'No high-risk capability triggers normalized; query baseline Android app hardening guidance.',
    });
  }

  const priorityRank: Record<RagThreatQuery['priority'], number> = {
    high: 3,
    medium: 2,
    low: 1,
  };
  queries.sort((a, b) => {
    const pDiff = priorityRank[b.priority] - priorityRank[a.priority];
    if (pDiff !== 0) return pDiff;
    return a.query_id.localeCompare(b.query_id);
  });

  return {
    rag_context_version: RAG_CONTEXT_VERSION,
    scan_id: bundle.scan_id,
    evidence_schema_version: bundle.schema_version,
    generated_at: bundle.normalized_at,
    total_queries: queries.length,
    queries,
  };
}
