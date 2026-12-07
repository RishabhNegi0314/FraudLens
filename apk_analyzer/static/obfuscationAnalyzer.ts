import type { ApkExtractionOutput } from '../types';
import type { AnalysisFinding, ObfuscationIndicatorsResult } from '../analysisTypes';

function isShortObfuscatedComponent(componentName: string): boolean {
  const parts = componentName.split('.');
  const simpleName = parts[parts.length - 1] || componentName;
  return /^[a-zA-Z]{1,2}$/.test(simpleName);
}

export function analyzeObfuscationAndLoading(extraction: ApkExtractionOutput): {
  result: ObfuscationIndicatorsResult;
  findings: AnalysisFinding[];
} {
  const reflectionRefs = extraction.api_indicators.filter(
    (a) => a.category === 'reflection',
  );
  const dynamicLoadRefs = extraction.api_indicators.filter(
    (a) => a.category === 'dynamic_code_loading',
  );
  const dynamicNativeRefs = extraction.api_indicators.filter(
    (a) =>
      a.category === 'execution' &&
      /loadLibrary/i.test(a.matched_string),
  );

  const allComponents = [
    ...extraction.activities,
    ...extraction.services,
    ...extraction.receivers,
    ...extraction.providers,
  ];
  const shortNamedComponents = allComponents.filter(isShortObfuscatedComponent);
  const shortRatio =
    allComponents.length > 0
      ? Number((shortNamedComponents.length / allComponents.length).toFixed(3))
      : 0;

  const encodedPatterns = extraction.suspicious_strings.filter((s) =>
    /DexClassLoader|InMemoryDexClassLoader|su\b|pm\s+install/i.test(s.value),
  );

  const findings: AnalysisFinding[] = [];

  if (dynamicLoadRefs.length > 0) {
    findings.push({
      finding_id: 'obf-dynamic-code-loading',
      category: 'obfuscation_dynamic_loading',
      title: `Dynamic DEX / Class Loading References (${dynamicLoadRefs.length})`,
      description:
        'Application references DexClassLoader, InMemoryDexClassLoader, or PathClassLoader APIs, enabling dynamic loading of external bytecode at runtime.',
      severity: 'medium',
      confidence: 0.82,
      evidence: dynamicLoadRefs.map((r) => `${r.matched_string} [${r.source}]`),
      evidence_sources: Array.from(new Set(dynamicLoadRefs.map((r) => r.source))),
      detection_method: 'static_dex_reference',
      epistemic_status: 'static_indicator',
      limitations:
        'Dynamic class loading can be used legitimately by multidex/plugin frameworks or anti-tamper SDKs as well as malware droppers.',
    });
  }

  if (reflectionRefs.length > 0) {
    findings.push({
      finding_id: 'obf-java-reflection',
      category: 'obfuscation_dynamic_loading',
      title: `Java Reflection Usage Indicators (${reflectionRefs.length})`,
      description:
        'Application contains Java reflection references (Method/Class.forName/setAccessible). Reflection is common in legitimate JSON/DI libraries as well as evasion code.',
      severity: 'low',
      confidence: 0.78,
      evidence: reflectionRefs.map((r) => `${r.matched_string} [${r.source}]`),
      evidence_sources: Array.from(new Set(reflectionRefs.map((r) => r.source))),
      detection_method: 'static_dex_reference',
      epistemic_status: 'static_indicator',
      limitations:
        'Reflection does not indicate malicious intent on its own and cannot reveal the target class resolved at runtime.',
    });
  }

  if (shortRatio >= 0.2 && shortNamedComponents.length >= 2) {
    findings.push({
      finding_id: 'obf-short-component-names',
      category: 'obfuscation_dynamic_loading',
      title: 'High Proportion of Short/Minified Component Names',
      description: `${shortNamedComponents.length} of ${allComponents.length} declared manifest components use 1–2 character class names, suggesting aggressive ProGuard/R8 shrinking.`,
      severity: 'info',
      confidence: 0.7,
      evidence: shortNamedComponents.slice(0, 12),
      evidence_sources: ['AndroidManifest.xml'],
      detection_method: 'static_manifest_inspection',
      epistemic_status: 'static_indicator',
      limitations:
        'ProGuard/R8 minification is standard commercial release hardening and is not an indicator of malware.',
    });
  }

  return {
    result: {
      reflection_detected: reflectionRefs.length > 0,
      dynamic_code_loading_detected: dynamicLoadRefs.length > 0,
      native_libraries_count: extraction.native_libraries.length,
      dynamic_native_load_detected:
        dynamicNativeRefs.length > 0 || extraction.native_libraries.length > 0,
      suspicious_string_patterns_count: encodedPatterns.length,
      short_obfuscated_component_ratio: shortRatio,
      short_named_components: shortNamedComponents,
      assessment_note:
        'Obfuscation, ProGuard/R8 minification, reflection, and native .so libraries are common in legitimate production Android apps and are never treated as proof of malware.',
    },
    findings,
  };
}
