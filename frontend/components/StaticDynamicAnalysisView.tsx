import { useEffect, useState, type ChangeEvent } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  FileJson,
  Info,
  Play,
  ShieldAlert,
} from 'lucide-react';
import {
  fetchScanAnalysis,
  fetchScanFeatures,
  fetchScanRagQueries,
  importScanDynamicReport,
  runScanStaticAnalysis,
} from '../api';
import type {
  EvidenceSeverity,
  FullScanAnalysisRecord,
  MlFeatureVectorOutput,
  RagQueryContextBundle,
} from '../types';
import { MlAnalysisSection } from './MlAnalysisSection';

type AnalysisSectionId =
  | 'summary'
  | 'permissions'
  | 'apis'
  | 'components'
  | 'urls'
  | 'obfuscation'
  | 'dynamic'
  | 'evidence'
  | 'ml';

function SeverityBadge({ severity }: { severity: EvidenceSeverity }) {
  const styles: Record<EvidenceSeverity, string> = {
    critical: 'border-red-500/50 bg-red-950/60 text-red-200',
    high: 'border-red-500/40 bg-red-950/40 text-red-300',
    medium: 'border-amber-500/40 bg-amber-950/40 text-amber-200',
    low: 'border-sky-500/35 bg-sky-950/40 text-sky-200',
    info: 'border-slate-700 bg-slate-800/70 text-slate-300',
  };

  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase tracking-wide whitespace-nowrap shrink-0 ${styles[severity]}`}
    >
      {severity}
    </span>
  );
}

interface StaticDynamicAnalysisViewProps {
  scanId: string;
  onAnalysisUpdated?: () => void;
}

export function StaticDynamicAnalysisView({
  scanId,
  onAnalysisUpdated,
}: StaticDynamicAnalysisViewProps) {
  const [analysis, setAnalysis] = useState<FullScanAnalysisRecord | null>(null);
  const [loading, setLoading] = useState(true);
  const [runningStatic, setRunningStatic] = useState(false);
  const [importingDynamic, setImportingDynamic] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dynamicError, setDynamicError] = useState<string | null>(null);
  const [activeSection, setActiveSection] = useState<AnalysisSectionId>('summary');
  const [dynamicJsonText, setDynamicJsonText] = useState('');
  const [mlFeatures, setMlFeatures] = useState<MlFeatureVectorOutput | null>(null);
  const [ragContext, setRagContext] = useState<RagQueryContextBundle | null>(null);

  function loadDownstreamInterfaces(targetScanId: string, hasEvidence: boolean) {
    if (!hasEvidence) {
      setMlFeatures(null);
      setRagContext(null);
      return;
    }
    void Promise.all([
      fetchScanFeatures(targetScanId).catch(() => null),
      fetchScanRagQueries(targetScanId).catch(() => null),
    ]).then(([feat, rag]) => {
      setMlFeatures(feat);
      setRagContext(rag);
    });
  }

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);

    fetchScanAnalysis(scanId)
      .then((res) => {
        if (active) {
          setAnalysis(res);
          loadDownstreamInterfaces(scanId, Boolean(res.normalized_evidence));
        }
      })
      .catch((err) => {
        if (active) {
          setError(err instanceof Error ? err.message : 'Unable to fetch analysis state.');
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [scanId]);

  async function handleRunStaticAnalysis() {
    setRunningStatic(true);
    setError(null);
    try {
      const updated = await runScanStaticAnalysis(scanId);
      setAnalysis(updated);
      loadDownstreamInterfaces(scanId, Boolean(updated.normalized_evidence));
      onAnalysisUpdated?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Static analysis failed.');
    } finally {
      setRunningStatic(false);
    }
  }

  async function submitDynamicJson(rawText: string) {
    setDynamicError(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      setDynamicError('Invalid JSON syntax in dynamic report.');
      return;
    }

    setImportingDynamic(true);
    try {
      const updated = await importScanDynamicReport(scanId, parsed);
      setAnalysis(updated);
      loadDownstreamInterfaces(scanId, Boolean(updated.normalized_evidence));
      setActiveSection('dynamic');
      onAnalysisUpdated?.();
    } catch (err) {
      setDynamicError(
        err instanceof Error ? err.message : 'Dynamic report validation failed.',
      );
    } finally {
      setImportingDynamic(false);
    }
  }

  async function handleDynamicFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setDynamicJsonText(text);
    await submitDynamicJson(text);
  }

  const sections: Array<{ id: AnalysisSectionId; label: string }> = [
    { id: 'summary', label: '1. Static Summary' },
    { id: 'permissions', label: '2. Permission Intelligence' },
    { id: 'apis', label: '3. Sensitive APIs' },
    { id: 'components', label: '4. Component Exposure' },
    { id: 'urls', label: '5. URL & Domains' },
    { id: 'obfuscation', label: '6. Obfuscation' },
    { id: 'dynamic', label: '7. Dynamic Analysis' },
    { id: 'evidence', label: '8. Unified Evidence' },
    { id: 'ml', label: '9. ML Classification' },
  ];

  const staticData = analysis?.static_analysis ?? null;
  const dynamicData = analysis?.dynamic_analysis ?? null;
  const evidenceData = analysis?.normalized_evidence ?? null;

  return (
    <section
      aria-label="Static and Dynamic Security Analysis"
      className="space-y-6 rounded-xl border border-slate-800/90 bg-[#0F172A] p-6"
    >
      <div className="flex flex-col gap-4 border-b border-slate-800/80 pb-5 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-lg font-semibold text-slate-50">
            Static, Dynamic & Evidence Analysis
          </h2>
          <p className="mt-1 text-xs text-slate-400">
            Separates static indicators, heuristic correlations, imported runtime observations, and
            deduplicated evidence.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void handleRunStaticAnalysis()}
          disabled={runningStatic || loading}
          className="inline-flex min-h-[40px] items-center gap-2 rounded-lg bg-sky-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-sky-500 disabled:opacity-60 whitespace-nowrap shrink-0"
        >
          <Play className="h-3.5 w-3.5" aria-hidden="true" />
          {runningStatic
            ? 'Analyzing APK...'
            : staticData
              ? 'Re-run Static Analysis'
              : 'Run Static Analysis'}
        </button>
      </div>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-lg border border-red-500/30 bg-red-950/20 px-4 py-3 text-sm text-red-200"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {loading && (
        <p className="text-xs text-slate-400" aria-live="polite">
          Loading analysis results...
        </p>
      )}

      {!loading && analysis && (
        <>
          {/* Section Navigation */}
          <div
            role="tablist"
            aria-label="Security analysis sections"
            className="flex flex-wrap gap-1.5 rounded-lg bg-[#090E1A]/70 p-1.5"
          >
            {sections.map((sec) => {
              const isActive = activeSection === sec.id;
              return (
                <button
                  key={sec.id}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  onClick={() => setActiveSection(sec.id)}
                  className={`min-h-[34px] rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    isActive
                      ? 'bg-sky-600 text-white'
                      : 'text-slate-300 hover:bg-slate-800/70 hover:text-slate-100'
                  }`}
                >
                  {sec.label}
                </button>
              );
            })}
          </div>

          {!staticData && activeSection !== 'dynamic' && activeSection !== 'ml' && (
            <div className="rounded-lg border border-slate-800 bg-[#090E1A]/50 p-6 text-center">
              <p className="text-sm text-slate-300">
                Static analysis has not been executed for this scan yet.
              </p>
              <p className="mt-1 text-xs text-slate-400">
                Click &ldquo;Run Static Analysis&rdquo; to evaluate extracted permissions, DEX
                APIs, exported components, URLs, and obfuscation indicators.
              </p>
            </div>
          )}

          {/* 1. Static Analysis Summary */}
          {activeSection === 'summary' && staticData && (
            <div className="space-y-5">
              <div className="flex items-start gap-2.5 rounded-lg border border-slate-800 bg-[#090E1A]/60 px-4 py-3 text-xs text-slate-300">
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />
                <span>{staticData.epistemic_notice}</span>
              </div>

              <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
                {(['critical', 'high', 'medium', 'low', 'info'] as const).map((sev) => (
                  <div
                    key={sev}
                    className="rounded-lg border border-slate-800/80 bg-[#090E1A]/60 p-3.5"
                  >
                    <p className="text-[11px] font-medium uppercase text-slate-400">{sev}</p>
                    <p className="mt-1 font-mono text-xl font-semibold text-slate-100 tabular-nums">
                      {staticData.severity_counts[sev] ?? 0}
                    </p>
                  </div>
                ))}
              </div>

              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-slate-200">
                  Static & Correlated Findings ({staticData.findings.length})
                </h3>
                {staticData.findings.map((finding) => (
                  <article
                    key={finding.finding_id}
                    className="space-y-2 rounded-lg border border-slate-800/80 bg-[#090E1A]/50 p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h4 className="text-sm font-semibold text-slate-100">{finding.title}</h4>
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={finding.severity} />
                        <span className="font-mono text-xs text-slate-400 tabular-nums">
                          {Math.round(finding.confidence * 100)}% conf
                        </span>
                      </div>
                    </div>
                    <p className="text-xs leading-relaxed text-slate-300">
                      {finding.description}
                    </p>
                    <p className="font-mono text-[11px] text-slate-400">
                      Method: {finding.detection_method} · Status: {finding.epistemic_status} ·
                      Sources: {finding.evidence_sources.join(', ')}
                    </p>
                    <p className="text-[11px] text-amber-200/80">
                      Limitation: {finding.limitations}
                    </p>
                  </article>
                ))}
              </div>
            </div>
          )}

          {/* 2. Permission Intelligence */}
          {activeSection === 'permissions' && staticData && (
            <div className="space-y-5">
              <p className="text-xs text-slate-300">
                {staticData.permission_intelligence.runtime_grant_note}
              </p>

              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                {Object.entries(staticData.permission_intelligence.counts_by_level).map(
                  ([level, count]) => (
                    <div
                      key={level}
                      className="rounded-lg border border-slate-800/80 bg-[#090E1A]/60 p-3.5"
                    >
                      <p className="text-xs text-slate-400">{level.replace(/_/g, ' ')}</p>
                      <p className="mt-1 font-mono text-xl font-semibold text-slate-100 tabular-nums">
                        {count}
                      </p>
                    </div>
                  ),
                )}
              </div>

              {staticData.permission_intelligence.suspicious_combinations.length > 0 && (
                <div className="space-y-2.5">
                  <h3 className="text-xs font-semibold text-slate-200">
                    Permission Combinations
                  </h3>
                  {staticData.permission_intelligence.suspicious_combinations.map((combo) => (
                    <div
                      key={combo.combination_id}
                      className="space-y-1.5 rounded-lg border border-slate-800/80 bg-[#090E1A]/50 p-4"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-slate-100">
                          {combo.title}
                        </span>
                        <SeverityBadge severity={combo.severity} />
                      </div>
                      <p className="text-xs text-slate-300">{combo.explanation}</p>
                      <p className="font-mono text-[11px] text-sky-300">
                        {combo.permissions_involved.join(' + ')}
                      </p>
                    </div>
                  ))}
                </div>
              )}

              <div className="overflow-x-auto rounded-lg border border-slate-800/80 bg-[#090E1A]/50">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800/80 text-slate-400">
                      <th scope="col" className="px-4 py-2.5">Permission</th>
                      <th scope="col" className="px-4 py-2.5">Level</th>
                      <th scope="col" className="px-4 py-2.5">Domain</th>
                      <th scope="col" className="px-4 py-2.5">Notes</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {staticData.permission_intelligence.classified_permissions.map((p) => (
                      <tr key={p.permission}>
                        <td className="px-4 py-2 font-mono text-slate-200">{p.short_name}</td>
                        <td className="px-4 py-2 font-mono text-slate-300">
                          {p.protection_level}
                        </td>
                        <td className="px-4 py-2 text-slate-300">{p.capability_domain}</td>
                        <td className="px-4 py-2 text-slate-400">{p.rationale}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* 3. Sensitive API Findings */}
          {activeSection === 'apis' && staticData && (
            <div className="space-y-4">
              <p className="font-mono text-xs text-slate-300 tabular-nums">
                Total indicators: {staticData.sensitive_api_findings.total_indicators} ·
                Categories:{' '}
                {staticData.sensitive_api_findings.categories_detected.join(', ') || 'none'}
              </p>
              {staticData.sensitive_api_findings.items.length === 0 ? (
                <p className="text-sm text-slate-400">
                  No sensitive API indicators observed in DEX strings.
                </p>
              ) : (
                <div className="overflow-x-auto rounded-lg border border-slate-800/80 bg-[#090E1A]/50">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800/80 text-slate-400">
                        <th scope="col" className="px-4 py-2.5">Severity</th>
                        <th scope="col" className="px-4 py-2.5">Category</th>
                        <th scope="col" className="px-4 py-2.5">Source</th>
                        <th scope="col" className="px-4 py-2.5">Matched Symbol</th>
                        <th scope="col" className="px-4 py-2.5">Context</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {staticData.sensitive_api_findings.items.map((item, idx) => (
                        <tr key={`${item.source}-${item.category}-${idx}`}>
                          <td className="px-4 py-2">
                            <SeverityBadge severity={item.severity} />
                          </td>
                          <td className="px-4 py-2 font-mono text-sky-300">{item.category}</td>
                          <td className="px-4 py-2 font-mono text-slate-400">{item.source}</td>
                          <td className="px-4 py-2 font-mono text-slate-200 break-all">
                            {item.matched_string}
                          </td>
                          <td className="px-4 py-2 text-slate-400">{item.interpretation}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* 4. Component Exposure */}
          {activeSection === 'components' && staticData && (
            <div className="space-y-4">
              <p className="text-xs text-slate-300">
                {staticData.component_exposure.assessment_note}
              </p>
              <div className="overflow-x-auto rounded-lg border border-slate-800/80 bg-[#090E1A]/50">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800/80 text-slate-400">
                      <th scope="col" className="px-4 py-2.5">Severity</th>
                      <th scope="col" className="px-4 py-2.5">Type</th>
                      <th scope="col" className="px-4 py-2.5">Component</th>
                      <th scope="col" className="px-4 py-2.5">Permission Guard</th>
                      <th scope="col" className="px-4 py-2.5">Exposure Analysis</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {staticData.component_exposure.exported_entries.map((entry) => (
                      <tr key={`${entry.type}-${entry.name}`}>
                        <td className="px-4 py-2">
                          <SeverityBadge severity={entry.severity} />
                        </td>
                        <td className="px-4 py-2 font-mono text-sky-300">{entry.type}</td>
                        <td className="px-4 py-2 font-mono text-slate-200 break-all">
                          {entry.name}
                        </td>
                        <td className="px-4 py-2 font-mono text-slate-400">
                          {entry.protected_by_permission ?? 'None'}
                        </td>
                        <td className="px-4 py-2 text-slate-300">
                          {entry.exposure_explanation}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* 5. URL and Domain Intelligence */}
          {activeSection === 'urls' && staticData && (
            <div className="space-y-4">
              <p className="text-xs text-slate-300">
                {staticData.url_domain_intelligence.assessment_note}
              </p>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/60 p-3.5">
                  <p className="text-xs text-slate-400">Extracted URLs</p>
                  <p className="mt-1 font-mono text-xl font-semibold text-slate-100 tabular-nums">
                    {staticData.url_domain_intelligence.total_urls}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/60 p-3.5">
                  <p className="text-xs text-slate-400">Cleartext HTTP</p>
                  <p className="mt-1 font-mono text-xl font-semibold text-slate-100 tabular-nums">
                    {staticData.url_domain_intelligence.cleartext_http_count}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/60 p-3.5">
                  <p className="text-xs text-slate-400">IP-Literal Endpoints</p>
                  <p className="mt-1 font-mono text-xl font-semibold text-slate-100 tabular-nums">
                    {staticData.url_domain_intelligence.ip_literal_count}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/60 p-3.5">
                  <p className="text-xs text-slate-400">Threat Intel Matches</p>
                  <p className="mt-1 font-mono text-xl font-semibold text-slate-100 tabular-nums">
                    {staticData.url_domain_intelligence.threat_intel_matches}
                  </p>
                </div>
              </div>

              {staticData.url_domain_intelligence.urls.length > 0 && (
                <div className="overflow-x-auto rounded-lg border border-slate-800/80 bg-[#090E1A]/50">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800/80 text-slate-400">
                        <th scope="col" className="px-4 py-2.5">Severity</th>
                        <th scope="col" className="px-4 py-2.5">URL</th>
                        <th scope="col" className="px-4 py-2.5">Source</th>
                        <th scope="col" className="px-4 py-2.5">Heuristic Flags</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {staticData.url_domain_intelligence.urls.slice(0, 50).map((u, idx) => (
                        <tr key={`${u.source}-${u.url}-${idx}`}>
                          <td className="px-4 py-2">
                            <SeverityBadge severity={u.severity} />
                          </td>
                          <td className="px-4 py-2 font-mono text-slate-200 break-all">
                            {u.url}
                          </td>
                          <td className="px-4 py-2 font-mono text-slate-400">{u.source}</td>
                          <td className="px-4 py-2 text-slate-300">
                            {u.heuristic_flags.join(', ') || 'none'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* 6. Obfuscation Indicators */}
          {activeSection === 'obfuscation' && staticData && (
            <div className="space-y-4">
              <p className="text-xs text-slate-300">
                {staticData.obfuscation_indicators.assessment_note}
              </p>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/60 p-4 text-xs">
                  <p className="text-slate-400">Java Reflection</p>
                  <p className="mt-1 font-semibold text-slate-100">
                    {staticData.obfuscation_indicators.reflection_detected
                      ? 'Detected'
                      : 'Not Detected'}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/60 p-4 text-xs">
                  <p className="text-slate-400">Dynamic Class Loading</p>
                  <p className="mt-1 font-semibold text-slate-100">
                    {staticData.obfuscation_indicators.dynamic_code_loading_detected
                      ? 'Detected'
                      : 'Not Detected'}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/60 p-4 text-xs">
                  <p className="text-slate-400">Short Component Ratio</p>
                  <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                    {(
                      staticData.obfuscation_indicators.short_obfuscated_component_ratio * 100
                    ).toFixed(1)}
                    %
                  </p>
                </div>
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/60 p-4 text-xs">
                  <p className="text-slate-400">Native Libraries (.so) / Dynamic Native Load</p>
                  <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                    {staticData.obfuscation_indicators.native_libraries_count} .so files ·{' '}
                    {staticData.obfuscation_indicators.dynamic_native_load_detected
                      ? 'Native Load Detected'
                      : 'None Detected'}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/60 p-4 text-xs">
                  <p className="text-slate-400">High-Risk String Patterns</p>
                  <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                    {staticData.obfuscation_indicators.suspicious_string_patterns_count} matched
                  </p>
                </div>
              </div>
            </div>
          )}

          {/* 7. Dynamic Analysis */}
          {activeSection === 'dynamic' && dynamicData && (
            <div className="space-y-5">
              <div className="rounded-lg border border-slate-800 bg-[#090E1A]/60 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    {dynamicData.dynamic_analysis_status === 'imported' ? (
                      <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                    ) : (
                      <AlertTriangle className="h-4 w-4 text-amber-400" aria-hidden="true" />
                    )}
                    <span className="text-sm font-semibold text-slate-100">
                      Dynamic Analysis Status:{' '}
                      {dynamicData.dynamic_analysis_status === 'imported'
                        ? `Imported (${dynamicData.source_tool})`
                        : 'Unavailable'}
                    </span>
                  </div>
                </div>
                <p className="mt-1.5 text-xs text-slate-400">{dynamicData.reason}</p>
              </div>

              <div className="space-y-3 rounded-lg border border-slate-800/80 bg-[#090E1A]/50 p-4">
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <h3 className="text-xs font-semibold text-slate-200">
                      Import MobSF or Sandbox Dynamic JSON Report
                    </h3>
                    <p className="mt-0.5 text-[11px] text-slate-400">
                      Upload a JSON report or paste structured runtime findings. Never inferred
                      from static analysis.
                    </p>
                  </div>
                  <label className="inline-flex min-h-[36px] cursor-pointer items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 whitespace-nowrap shrink-0">
                    <FileJson className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Upload JSON</span>
                    <input
                      type="file"
                      accept=".json,application/json"
                      onChange={(e) => void handleDynamicFileChange(e)}
                      className="sr-only"
                    />
                  </label>
                </div>

                <label htmlFor={`dynamic-json-${scanId}`} className="sr-only">
                  Dynamic report JSON payload
                </label>
                <textarea
                  id={`dynamic-json-${scanId}`}
                  rows={4}
                  value={dynamicJsonText}
                  onChange={(e) => setDynamicJsonText(e.target.value)}
                  placeholder='{"source_tool":"mobsf_dynamic","network_requests":[{"url":"https://api.example.com","timestamp":"2026-12-06T09:00:00Z"}]}'
                  className="w-full rounded-lg border border-slate-800 bg-[#090E1A] p-3 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
                />

                {dynamicError && (
                  <p role="alert" className="text-xs text-red-300">
                    {dynamicError}
                  </p>
                )}

                <div className="flex justify-end">
                  <button
                    type="button"
                    disabled={importingDynamic || dynamicJsonText.trim().length === 0}
                    onClick={() => void submitDynamicJson(dynamicJsonText)}
                    className="min-h-[38px] rounded-lg bg-sky-600 px-4 py-2 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
                  >
                    {importingDynamic ? 'Importing...' : 'Import Dynamic Report'}
                  </button>
                </div>
              </div>

              {dynamicData.observations.length > 0 && (
                <div className="overflow-x-auto rounded-lg border border-slate-800/80 bg-[#090E1A]/50">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800/80 text-slate-400">
                        <th scope="col" className="px-4 py-2.5">Severity</th>
                        <th scope="col" className="px-4 py-2.5">Category</th>
                        <th scope="col" className="px-4 py-2.5">Origin</th>
                        <th scope="col" className="px-4 py-2.5">Indicator</th>
                        <th scope="col" className="px-4 py-2.5">Source / Timestamp</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {dynamicData.observations.map((obs) => (
                        <tr key={obs.observation_id}>
                          <td className="px-4 py-2">
                            <SeverityBadge severity={obs.severity} />
                          </td>
                          <td className="px-4 py-2 font-mono text-sky-300">{obs.category}</td>
                          <td className="px-4 py-2 font-mono text-slate-300">
                            {obs.observation_origin}
                          </td>
                          <td className="px-4 py-2 text-slate-200">
                            <p className="font-mono">{obs.indicator}</p>
                            <p className="text-slate-400">{obs.description}</p>
                          </td>
                          <td className="px-4 py-2 font-mono text-[11px] text-slate-400">
                            <p>{obs.source}</p>
                            <p>{obs.timestamp ?? 'No timestamp'}</p>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* 8. Unified Evidence */}
          {activeSection === 'evidence' && evidenceData && (
            <div className="space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#090E1A]/60 px-4 py-3 text-xs text-slate-300">
                <span className="font-mono tabular-nums">
                  Schema v{evidenceData.schema_version ?? '4.0'} · Normalized Evidence:{' '}
                  {evidenceData.total_normalized_evidence} (from{' '}
                  {evidenceData.total_raw_findings} raw,{' '}
                  {evidenceData.deduplicated_merged_count} deduplicated,{' '}
                  {evidenceData.correlation_records_count ?? 0} correlated)
                </span>
                <span className="font-mono text-[11px] text-slate-400">
                  Digest: {evidenceData.input_digest?.slice(0, 12) ?? '—'}
                </span>
              </div>

              {evidenceData.validation_warnings &&
                evidenceData.validation_warnings.length > 0 && (
                  <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 px-4 py-3 text-xs text-amber-200">
                    {evidenceData.validation_warnings.length} validation warning(s) handled
                    without dropping evidence.
                  </div>
                )}

              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                {mlFeatures && (
                  <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/60 p-4 text-xs">
                    <p className="font-semibold text-slate-200">
                      ML-Ready Feature Vector (v{mlFeatures.feature_schema_version} ·{' '}
                      {mlFeatures.features.length} features)
                    </p>
                    <p className="mt-1 text-[11px] text-slate-400">
                      {mlFeatures.missing_value_policy}
                    </p>
                    <p className="mt-2 font-mono text-[11px] text-sky-300 break-all tabular-nums">
                      [{mlFeatures.features.join(', ')}]
                    </p>
                  </div>
                )}

                {ragContext && (
                  <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/60 p-4 text-xs">
                    <p className="font-semibold text-slate-200">
                      RAG Threat Context Queries (v{ragContext.rag_context_version} ·{' '}
                      {ragContext.total_queries} queries)
                    </p>
                    <ul className="mt-2 space-y-1.5">
                      {ragContext.queries.slice(0, 3).map((q) => (
                        <li key={q.query_id} className="text-[11px] text-slate-300">
                          <span className="font-mono uppercase text-sky-300">[{q.priority}]</span>{' '}
                          {q.query_text}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>

              <div className="space-y-3">
                {evidenceData.evidence.map((ev) => (
                  <article
                    key={ev.evidence_id}
                    className="space-y-2 rounded-lg border border-slate-800/80 bg-[#090E1A]/50 p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <ShieldAlert className="h-4 w-4 text-sky-400" aria-hidden="true" />
                        <h3 className="text-sm font-semibold text-slate-100">{ev.title}</h3>
                      </div>
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={ev.severity} />
                        <span className="font-mono text-xs text-slate-400 tabular-nums">
                          {Math.round(ev.confidence * 100)}%
                        </span>
                      </div>
                    </div>
                    <p className="text-xs text-slate-300">{ev.description}</p>
                    <p className="font-mono text-[11px] text-slate-400">
                      ID: {ev.evidence_id} · Source Type: {ev.source_type ?? ev.source_layer} ·
                      Source File: {ev.source_file ?? 'N/A'} · Method: {ev.detection_method} ·
                      Status: {ev.epistemic_status}
                    </p>
                    <p className="font-mono text-[11px] text-slate-500">
                      Raw Refs: {ev.raw_evidence_reference?.length ?? ev.deduplicated_count} ·
                      Linked IDs:{' '}
                      {ev.related_evidence_ids && ev.related_evidence_ids.length > 0
                        ? ev.related_evidence_ids.join(', ')
                        : 'None'}
                    </p>
                    <p className="text-[11px] text-amber-200/80">
                      Limitation: {ev.limitations}
                    </p>
                  </article>
                ))}
              </div>
            </div>
          )}

          {/* 9. ML Classification */}
          {activeSection === 'ml' && (
            <MlAnalysisSection
              scanId={scanId}
              hasEvidence={Boolean(evidenceData)}
              featureVector={mlFeatures}
              onPredictionUpdated={onAnalysisUpdated}
            />
          )}
        </>
      )}
    </section>
  );
}
