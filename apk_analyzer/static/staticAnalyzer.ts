import type { ApkExtractionOutput } from '../types';
import type { EvidenceSeverity, StaticAnalysisResult } from '../analysisTypes';
import { analyzeSensitiveApis } from './apiAnalyzer';
import { analyzeComponentExposure } from './componentAnalyzer';
import { correlateStaticSignals } from './correlationEngine';
import { analyzeObfuscationAndLoading } from './obfuscationAnalyzer';
import { classifyPermissions } from './permissionAnalyzer';
import { analyzeUrlsAndDomains } from './urlAnalyzer';

export function runStaticAnalysis(extraction: ApkExtractionOutput): StaticAnalysisResult {
  const permOut = classifyPermissions(extraction.permissions);
  const apiOut = analyzeSensitiveApis(extraction.api_indicators);
  const compOut = analyzeComponentExposure(extraction);
  const urlOut = analyzeUrlsAndDomains(extraction.urls, extraction.suspicious_strings);
  const obfOut = analyzeObfuscationAndLoading(extraction);

  const correlatedFindings = correlateStaticSignals({
    extraction,
    permissions: permOut.intelligence,
    apis: apiOut.result,
    components: compOut.result,
    urls: urlOut.result,
    obfuscation: obfOut.result,
  });

  const allFindings = [
    ...correlatedFindings,
    ...permOut.findings,
    ...apiOut.findings,
    ...compOut.findings,
    ...urlOut.findings,
    ...obfOut.findings,
  ];

  const severityCounts: Record<EvidenceSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  for (const f of allFindings) {
    severityCounts[f.severity]++;
  }

  return {
    analysis_version: 'stage3-static-1.0',
    analyzed_at: new Date().toISOString(),
    scan_id: extraction.scan_id,
    epistemic_notice:
      'Static analysis inspects APK manifest, DEX symbols, and archive metadata without executing the binary. Static indicators and heuristic correlations do not confirm runtime behavior or malicious intent.',
    permission_intelligence: permOut.intelligence,
    sensitive_api_findings: apiOut.result,
    component_exposure: compOut.result,
    url_domain_intelligence: urlOut.result,
    obfuscation_indicators: obfOut.result,
    findings: allFindings,
    severity_counts: severityCounts,
  };
}
