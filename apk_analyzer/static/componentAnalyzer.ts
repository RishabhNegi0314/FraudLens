import type { ApkExtractionOutput } from '../types';
import type {
  AnalysisFinding,
  ComponentExposureEntry,
  ComponentExposureResult,
  EvidenceSeverity,
} from '../analysisTypes';

export function analyzeComponentExposure(extraction: ApkExtractionOutput): {
  result: ComponentExposureResult;
  findings: AnalysisFinding[];
} {
  const deduped = new Map<string, ComponentExposureEntry>();

  for (const comp of extraction.exported_components) {
    const key = `${comp.type}:${comp.name}`;
    if (deduped.has(key)) continue;

    const hasPerm = Boolean(comp.permission && comp.permission.trim().length > 0);
    let severity: EvidenceSeverity = 'info';
    let explanation = '';

    if (comp.type === 'activity') {
      severity = 'info';
      explanation = hasPerm
        ? `Exported activity protected by permission "${comp.permission}".`
        : 'Exported activity (standard for launcher screens and deep links); external apps can launch this screen.';
    } else if (comp.type === 'provider') {
      severity = hasPerm ? 'low' : 'medium';
      explanation = hasPerm
        ? `Exported content provider guarded by permission "${comp.permission}".`
        : 'Exported content provider without an explicit manifest permission may allow external apps to query or modify exposed URIs unless checked in code.';
    } else if (comp.type === 'service') {
      severity = hasPerm ? 'low' : 'medium';
      explanation = hasPerm
        ? `Exported service protected by permission "${comp.permission}".`
        : 'Exported service without an explicit manifest permission can be started or bound by other installed applications.';
    } else {
      severity = hasPerm ? 'low' : 'medium';
      explanation = hasPerm
        ? `Exported broadcast receiver protected by permission "${comp.permission}".`
        : 'Exported broadcast receiver without an explicit manifest permission can receive intents from third-party applications.';
    }

    deduped.set(key, {
      type: comp.type,
      name: comp.name,
      export_reason: comp.reason,
      protected_by_permission: comp.permission ?? null,
      severity,
      exposure_explanation: explanation,
    });
  }

  const entries = Array.from(deduped.values());
  const unprotectedSensitive = entries.filter(
    (e) => e.protected_by_permission === null && e.type !== 'activity',
  );

  const totalComponents =
    extraction.activities.length +
    extraction.services.length +
    extraction.receivers.length +
    extraction.providers.length;

  const findings: AnalysisFinding[] = [];

  if (unprotectedSensitive.length > 0) {
    findings.push({
      finding_id: 'component-unprotected-exported-ipc',
      category: 'component_exposure',
      title: `${unprotectedSensitive.length} Unprotected Exported IPC Component(s)`,
      description: `Detected ${unprotectedSensitive.length} exported service, receiver, or content provider component(s) without an explicit android:permission guard in AndroidManifest.xml.`,
      severity: 'medium',
      confidence: 0.85,
      evidence: unprotectedSensitive.map(
        (c) => `${c.type}: ${c.name} (${c.export_reason})`,
      ),
      evidence_sources: ['AndroidManifest.xml'],
      detection_method: 'static_manifest_inspection',
      epistemic_status: 'static_indicator',
      limitations:
        'Exported components are not malicious; components may still enforce caller UID/signature checks programmatically at runtime.',
    });
  } else if (entries.length > 0) {
    findings.push({
      finding_id: 'component-exported-summary',
      category: 'component_exposure',
      title: `${entries.length} Exported Application Entry Point(s) Reviewed`,
      description:
        'Exported activities or permission-guarded components detected. Exported launcher activities are normal for Android applications.',
      severity: 'info',
      confidence: 0.9,
      evidence: entries.slice(0, 10).map((e) => `${e.type}: ${e.name}`),
      evidence_sources: ['AndroidManifest.xml'],
      detection_method: 'static_manifest_inspection',
      epistemic_status: 'static_indicator',
      limitations:
        'Static inspection checks manifest attributes only and does not evaluate in-code Intent validation.',
    });
  }

  return {
    result: {
      total_components: totalComponents,
      counts_by_type: {
        activities: extraction.activities.length,
        services: extraction.services.length,
        receivers: extraction.receivers.length,
        providers: extraction.providers.length,
      },
      exported_count: entries.length,
      unprotected_exported_count: entries.filter((e) => !e.protected_by_permission).length,
      exported_entries: entries,
      assessment_note:
        'Exported components are a normal part of Android IPC (such as launcher activities and push receivers). Only unprotected exported services, receivers, or providers represent potential IPC exposure surfaces.',
    },
    findings,
  };
}
