import type { ApkExtractionOutput } from '../types';
import type {
  AnalysisFinding,
  ComponentExposureResult,
  ObfuscationIndicatorsResult,
  PermissionIntelligenceResult,
  SensitiveApiAnalysisResult,
  UrlDomainAnalysisResult,
} from '../analysisTypes';

export interface CorrelationInputs {
  extraction: ApkExtractionOutput;
  permissions: PermissionIntelligenceResult;
  apis: SensitiveApiAnalysisResult;
  components: ComponentExposureResult;
  urls: UrlDomainAnalysisResult;
  obfuscation: ObfuscationIndicatorsResult;
}

export function correlateStaticSignals(inputs: CorrelationInputs): AnalysisFinding[] {
  const findings: AnalysisFinding[] = [];
  const shortPerms = new Set(inputs.permissions.classified_permissions.map((p) => p.short_name));
  const apiCategories = new Set(inputs.apis.categories_detected);

  const hasSmsPerm =
    shortPerms.has('READ_SMS') ||
    shortPerms.has('RECEIVE_SMS') ||
    shortPerms.has('SEND_SMS');
  const hasSmsApi = apiCategories.has('sms');
  const hasNetworkCapability =
    shortPerms.has('INTERNET') || apiCategories.has('network');

  // 1. SMS Permission + SMS API + Network Capability Correlation
  if (hasSmsPerm && (hasSmsApi || hasNetworkCapability)) {
    const evidence: string[] = [];
    const sources = new Set<string>(['AndroidManifest.xml']);

    for (const p of ['READ_SMS', 'RECEIVE_SMS', 'SEND_SMS', 'INTERNET']) {
      if (shortPerms.has(p)) evidence.push(`Manifest permission: ${p}`);
    }
    for (const api of inputs.apis.items.filter((i) => i.category === 'sms')) {
      evidence.push(`DEX API: ${api.matched_string} [${api.source}]`);
      sources.add(api.source);
    }

    findings.push({
      finding_id: 'corr-sms-exposure-capability',
      category: 'correlated_capability',
      title: 'Potential SMS Data Access & Network Transmission Capability',
      description:
        'Application combines SMS manifest permissions with SMS messaging APIs and/or network access. This combination creates a potential SMS/OTP exposure surface if exercised maliciously.',
      severity: hasSmsApi && hasNetworkCapability ? 'high' : 'medium',
      confidence: hasSmsApi ? 0.84 : 0.72,
      evidence,
      evidence_sources: Array.from(sources),
      detection_method: 'static_heuristic_correlation',
      epistemic_status: 'heuristic_suspicion',
      limitations:
        'Static correlation identifies capability overlap only; legitimate OTP verification flows also combine SMS read permissions with network calls.',
    });
  }

  // 2. Dynamic Code Loading + Network / Suspicious URLs Correlation
  if (
    inputs.obfuscation.dynamic_code_loading_detected &&
    (hasNetworkCapability || inputs.urls.flagged_count > 0)
  ) {
    const dclItems = inputs.apis.items.filter(
      (i) => i.category === 'dynamic_code_loading',
    );
    const sources = new Set<string>(dclItems.map((i) => i.source));
    const evidence = dclItems.map((i) => `DEX API: ${i.matched_string} [${i.source}]`);
    for (const u of inputs.urls.urls.filter((u) => u.is_ip_literal).slice(0, 5)) {
      evidence.push(`Flagged URL: ${u.url} [${u.source}]`);
      sources.add(u.source);
    }

    findings.push({
      finding_id: 'corr-dynamic-payload-loading',
      category: 'correlated_capability',
      title: 'Dynamic Bytecode Loading Combined with Network Capability',
      description:
        'Application includes dynamic DEX/class loading APIs alongside network access or flagged endpoints, which could allow fetching and executing secondary code.',
      severity: inputs.urls.ip_literal_count > 0 ? 'high' : 'medium',
      confidence: inputs.urls.ip_literal_count > 0 ? 0.83 : 0.7,
      evidence,
      evidence_sources: Array.from(sources),
      detection_method: 'static_heuristic_correlation',
      epistemic_status: 'heuristic_suspicion',
      limitations:
        'Cannot verify statically whether DexClassLoader loads local verified assets or remote payloads.',
    });
  }

  // 3. Accessibility Abuse Capability Correlation
  if (
    (shortPerms.has('BIND_ACCESSIBILITY_SERVICE') || apiCategories.has('accessibility')) &&
    (shortPerms.has('SYSTEM_ALERT_WINDOW') || hasNetworkCapability)
  ) {
    const accApis = inputs.apis.items.filter((i) => i.category === 'accessibility');
    const sources = new Set<string>(['AndroidManifest.xml', ...accApis.map((a) => a.source)]);
    const evidence = [
      ...(shortPerms.has('BIND_ACCESSIBILITY_SERVICE')
        ? ['Manifest permission: BIND_ACCESSIBILITY_SERVICE']
        : []),
      ...(shortPerms.has('SYSTEM_ALERT_WINDOW')
        ? ['Manifest permission: SYSTEM_ALERT_WINDOW']
        : []),
      ...accApis.map((a) => `DEX API: ${a.matched_string} [${a.source}]`),
    ];

    findings.push({
      finding_id: 'corr-accessibility-ui-control',
      category: 'correlated_capability',
      title: 'Accessibility Automation Combined with Overlay or Network Access',
      description:
        'Detected AccessibilityService APIs or permissions combined with overlay or network capability, a pattern requiring verification of user-facing accessibility disclosures.',
      severity: shortPerms.has('BIND_ACCESSIBILITY_SERVICE') ? 'high' : 'medium',
      confidence: shortPerms.has('BIND_ACCESSIBILITY_SERVICE') ? 0.82 : 0.66,
      evidence,
      evidence_sources: Array.from(sources),
      detection_method: 'static_heuristic_correlation',
      epistemic_status: 'heuristic_suspicion',
      limitations:
        'Many UI automation SDKs bundle AccessibilityNodeInfo references without activating an AccessibilityService in the manifest.',
    });
  }

  // 4. Device Identifier / Telephony + Network Correlation (explicitly low/medium due to common SDK usage)
  if (
    (shortPerms.has('READ_PHONE_STATE') || apiCategories.has('telephony')) &&
    hasNetworkCapability
  ) {
    const telApis = inputs.apis.items.filter((i) => i.category === 'telephony');
    const sources = new Set<string>([
      ...(shortPerms.has('READ_PHONE_STATE') ? ['AndroidManifest.xml'] : []),
      ...telApis.map((t) => t.source),
    ]);
    findings.push({
      finding_id: 'corr-telephony-network-telemetry',
      category: 'correlated_capability',
      title: 'Device / Telephony Identifier Access with Network Capability',
      description:
        'Application references telephony/device identifier APIs or READ_PHONE_STATE alongside network access. Common in ad/analytics SDKs as well as tracking code.',
      severity: 'low',
      confidence: 0.74,
      evidence: [
        ...(shortPerms.has('READ_PHONE_STATE') ? ['Manifest permission: READ_PHONE_STATE'] : []),
        ...telApis.slice(0, 8).map((t) => `DEX API: ${t.matched_string} [${t.source}]`),
      ],
      evidence_sources: Array.from(sources),
      detection_method: 'static_heuristic_correlation',
      epistemic_status: 'static_indicator',
      limitations:
        'Modern Android (API 29+) restricts non-resettable hardware IDs (IMEI/serial) for third-party apps regardless of DEX symbols.',
    });
  }

  return findings;
}
