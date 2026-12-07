import { useState } from 'react';
import { AlertTriangle, CheckCircle2, ShieldAlert } from 'lucide-react';
import type { ApkExtractionOutput } from '../types';
import { StaticDynamicAnalysisView } from './StaticDynamicAnalysisView';

type ReportTab = 'permissions' | 'components' | 'dex' | 'assets' | 'warnings';

interface ExtractionReportViewProps {
  extraction: ApkExtractionOutput;
  onAnalysisUpdated?: () => void;
}

export function ExtractionReportView({
  extraction,
  onAnalysisUpdated,
}: ExtractionReportViewProps) {
  const [activeTab, setActiveTab] = useState<ReportTab>('permissions');

  const tabs: Array<{ id: ReportTab; label: string; count: number }> = [
    { id: 'permissions', label: 'Permissions', count: extraction.permissions.length },
    {
      id: 'components',
      label: 'Components',
      count:
        extraction.activities.length +
        extraction.services.length +
        extraction.receivers.length +
        extraction.providers.length,
    },
    {
      id: 'dex',
      label: 'DEX & APIs',
      count: extraction.api_indicators.length,
    },
    {
      id: 'assets',
      label: 'Native & Assets',
      count: extraction.native_libraries.length + extraction.assets.length,
    },
    {
      id: 'warnings',
      label: 'Warnings',
      count: extraction.extraction_warnings.length,
    },
  ];

  const hasWarnings = extraction.extraction_status === 'completed_with_warnings';

  return (
    <div className="space-y-6">
      <section
        aria-label="APK Extraction Report"
        className="space-y-6 rounded-xl border border-slate-800/90 bg-[#0F172A] p-6"
      >
      {/* Header Metadata */}
      <div className="flex flex-col gap-4 border-b border-slate-800/80 pb-5 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 space-y-1">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <span className="font-mono text-sky-400">Scan {extraction.scan_id.slice(0, 8)}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">
              {(extraction.file_size / 1024).toFixed(1)} KB
            </span>
          </div>
          <h2 className="truncate text-xl font-semibold text-slate-50">
            {extraction.package_name ?? extraction.file_name}
          </h2>
          <p className="font-mono text-xs text-slate-400 break-all">
            SHA-256: {extraction.sha256}
          </p>
        </div>

        <div className="shrink-0 text-xs">
          {hasWarnings ? (
            <span className="inline-flex items-center gap-1.5 font-medium text-amber-300">
              <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
              Extracted with Warnings
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 font-medium text-emerald-400">
              <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
              Extraction Completed
            </span>
          )}
        </div>
      </div>

      {/* Manifest & Certificate Summary Grid */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/60 p-4">
          <p className="text-xs text-slate-400">Package Name</p>
          <p className="mt-1.5 truncate font-mono text-sm font-medium text-slate-100">
            {extraction.package_name ?? 'Unavailable'}
          </p>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/60 p-4">
          <p className="text-xs text-slate-400">Version</p>
          <p className="mt-1.5 font-mono text-sm font-medium text-slate-100 tabular-nums">
            {extraction.version_name ?? 'Unavailable'}
            {extraction.version_code ? ` (code ${extraction.version_code})` : ''}
          </p>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/60 p-4">
          <p className="text-xs text-slate-400">SDK Compatibility</p>
          <p className="mt-1.5 font-mono text-sm font-medium text-slate-100 tabular-nums">
            min {extraction.min_sdk ?? '—'} · target {extraction.target_sdk ?? '—'}
          </p>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/60 p-4">
          <p className="text-xs text-slate-400">Signing Metadata</p>
          <div className="mt-1.5 flex items-center gap-1.5 text-xs font-medium text-slate-200">
            <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-amber-400" aria-hidden="true" />
            <span>
              {extraction.certificate_info.verification_status ===
              'metadata_inspected_not_cryptographically_verified'
                ? 'Inspected (Unverified)'
                : 'No Signing Metadata'}
            </span>
          </div>
          <p className="mt-1 font-mono text-[11px] text-slate-400">
            v1 JAR: {extraction.certificate_info.has_v1_jar_signature ? 'Yes' : 'No'} · v2+ Block:{' '}
            {extraction.certificate_info.has_apk_signing_block_v2_plus ? 'Yes' : 'No'}
          </p>
        </div>
      </div>

      {/* Inspection Sub-Tabs */}
      <div
        role="tablist"
        aria-label="Extraction detail sections"
        className="flex flex-wrap gap-1 rounded-lg bg-[#090E1A]/70 p-1"
      >
        {tabs.map((tab) => {
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={isActive}
              onClick={() => setActiveTab(tab.id)}
              className={`min-h-[36px] rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 tabular-nums ${
                isActive
                  ? 'bg-sky-600 text-white'
                  : 'text-slate-300 hover:bg-slate-800/70 hover:text-slate-100'
              }`}
            >
              {tab.label} ({tab.count})
            </button>
          );
        })}
      </div>

      {/* Tab Content */}
      {activeTab === 'permissions' && (
        <div className="space-y-4">
          {extraction.permissions.length === 0 ? (
            <p className="text-sm text-slate-400">
              No uses-permission entries declared in AndroidManifest.xml.
            </p>
          ) : (
            <ul className="divide-y divide-slate-800/60 rounded-lg border border-slate-800/80 bg-[#090E1A]/50">
              {extraction.permissions.map((perm) => (
                <li
                  key={perm}
                  className="px-4 py-2.5 font-mono text-xs text-slate-200 break-all"
                >
                  {perm}
                </li>
              ))}
            </ul>
          )}

          {extraction.permission_declarations.length > 0 && (
            <div className="space-y-2">
              <h3 className="text-xs font-semibold text-slate-300">
                Custom Permission Declarations
              </h3>
              <ul className="divide-y divide-slate-800/60 rounded-lg border border-slate-800/80 bg-[#090E1A]/50">
                {extraction.permission_declarations.map((decl) => (
                  <li key={decl} className="px-4 py-2 font-mono text-xs text-slate-300">
                    {decl}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {activeTab === 'components' && (
        <div className="space-y-5">
          <div>
            <h3 className="text-xs font-semibold text-slate-300">
              Exported Components ({extraction.exported_components.length})
            </h3>
            {extraction.exported_components.length === 0 ? (
              <p className="mt-2 text-sm text-slate-400">No exported components detected.</p>
            ) : (
              <div className="mt-2 overflow-x-auto rounded-lg border border-slate-800/80 bg-[#090E1A]/50">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800/80 text-slate-400">
                      <th scope="col" className="px-4 py-2.5">Type</th>
                      <th scope="col" className="px-4 py-2.5">Component Class</th>
                      <th scope="col" className="px-4 py-2.5">Export Basis</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {extraction.exported_components.map((comp) => (
                      <tr key={`${comp.type}-${comp.name}`}>
                        <td className="px-4 py-2 font-mono text-sky-300">{comp.type}</td>
                        <td className="px-4 py-2 font-mono text-slate-200">{comp.name}</td>
                        <td className="px-4 py-2 text-slate-400">{comp.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {(
              [
                ['Activities', extraction.activities],
                ['Services', extraction.services],
                ['Receivers', extraction.receivers],
                ['Providers', extraction.providers],
              ] as const
            ).map(([title, list]) => (
              <div
                key={title}
                className="rounded-lg border border-slate-800/80 bg-[#090E1A]/50 p-4"
              >
                <h4 className="text-xs font-semibold text-slate-200">
                  {title} ({list.length})
                </h4>
                {list.length === 0 ? (
                  <p className="mt-2 text-xs text-slate-500">None declared</p>
                ) : (
                  <ul className="mt-2 space-y-1">
                    {list.map((item) => (
                      <li key={item} className="truncate font-mono text-xs text-slate-300">
                        {item}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {activeTab === 'dex' && (
        <div className="space-y-5">
          <div>
            <h3 className="text-xs font-semibold text-slate-300">
              DEX Bytecode Files ({extraction.dex_files.length})
            </h3>
            {extraction.dex_files.length === 0 ? (
              <p className="mt-2 text-sm text-slate-400">No DEX files found.</p>
            ) : (
              <div className="mt-2 overflow-x-auto rounded-lg border border-slate-800/80 bg-[#090E1A]/50">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800/80 text-slate-400">
                      <th scope="col" className="px-4 py-2.5">File</th>
                      <th scope="col" className="px-4 py-2.5">Version</th>
                      <th scope="col" className="px-4 py-2.5 text-right">Strings</th>
                      <th scope="col" className="px-4 py-2.5 text-right">Size</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {extraction.dex_files.map((dex) => (
                      <tr key={dex.file_name}>
                        <td className="px-4 py-2 font-mono text-slate-200">{dex.file_name}</td>
                        <td className="px-4 py-2 font-mono text-slate-300">
                          {dex.valid_header ? `DEX ${dex.dex_version}` : 'Invalid Header'}
                        </td>
                        <td className="px-4 py-2 text-right font-mono text-slate-200 tabular-nums">
                          {dex.string_count}
                        </td>
                        <td className="px-4 py-2 text-right font-mono text-slate-400 tabular-nums">
                          {(dex.size_bytes / 1024).toFixed(1)} KB
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div>
            <h3 className="text-xs font-semibold text-slate-300">
              API Indicators ({extraction.api_indicators.length})
            </h3>
            {extraction.api_indicators.length === 0 ? (
              <p className="mt-2 text-sm text-slate-400">No sensitive API indicators detected in DEX strings.</p>
            ) : (
              <div className="mt-2 overflow-x-auto rounded-lg border border-slate-800/80 bg-[#090E1A]/50">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800/80 text-slate-400">
                      <th scope="col" className="px-4 py-2.5">Category</th>
                      <th scope="col" className="px-4 py-2.5">Indicator</th>
                      <th scope="col" className="px-4 py-2.5">Source</th>
                      <th scope="col" className="px-4 py-2.5">Matched Reference</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {extraction.api_indicators.map((api, idx) => (
                      <tr key={`${api.source}-${api.indicator}-${idx}`}>
                        <td className="px-4 py-2 font-mono text-sky-300">{api.category}</td>
                        <td className="px-4 py-2 text-slate-200">{api.indicator}</td>
                        <td className="px-4 py-2 font-mono text-slate-400">{api.source}</td>
                        <td className="px-4 py-2 font-mono text-slate-300 break-all">
                          {api.matched_string}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {extraction.urls.length > 0 && (
            <div>
              <h3 className="text-xs font-semibold text-slate-300">
                Embedded URLs ({extraction.urls.length})
              </h3>
              <ul className="mt-2 divide-y divide-slate-800/60 rounded-lg border border-slate-800/80 bg-[#090E1A]/50">
                {extraction.urls.map((u, idx) => (
                  <li key={`${u.source}-${u.url}-${idx}`} className="px-4 py-2 text-xs">
                    <span className="font-mono text-slate-200 break-all">{u.url}</span>
                    <span className="ml-2 font-mono text-slate-500">({u.source})</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {extraction.suspicious_strings.length > 0 && (
            <div>
              <h3 className="text-xs font-semibold text-slate-300">
                Suspicious Strings ({extraction.suspicious_strings.length})
              </h3>
              <ul className="mt-2 divide-y divide-slate-800/60 rounded-lg border border-slate-800/80 bg-[#090E1A]/50">
                {extraction.suspicious_strings.map((s, idx) => (
                  <li key={`${s.source}-${idx}`} className="px-4 py-2 text-xs">
                    <p className="font-mono text-amber-200 break-all">{s.value}</p>
                    <p className="mt-0.5 text-slate-400">
                      {s.reason} · {s.source}
                    </p>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {activeTab === 'assets' && (
        <div className="space-y-4">
          {extraction.certificate_info.certificates.length > 0 && (
            <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/50 p-4">
              <h3 className="text-xs font-semibold text-slate-200">
                Certificate Files (Metadata Inspected Only)
              </h3>
              <div className="mt-2 space-y-2">
                {extraction.certificate_info.certificates.map((cert) => (
                  <div key={cert.file_name} className="text-xs">
                    <p className="font-mono text-slate-100">
                      {cert.file_name} ({cert.signature_algorithm_hint})
                    </p>
                    <p className="font-mono text-slate-400 break-all">
                      SHA-256: {cert.sha256_digest}
                    </p>
                    {cert.subject_hints.length > 0 && (
                      <p className="text-slate-300">
                        Subject hints: {cert.subject_hints.join(' · ')}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/50 p-4">
              <h3 className="text-xs font-semibold text-slate-200">
                Native Libraries ({extraction.native_libraries.length})
              </h3>
              {extraction.native_libraries.length === 0 ? (
                <p className="mt-2 text-xs text-slate-500">No .so native libraries present.</p>
              ) : (
                <ul className="mt-2 space-y-1">
                  {extraction.native_libraries.map((lib) => (
                    <li key={lib} className="font-mono text-xs text-slate-300 break-all">
                      {lib}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="rounded-lg border border-slate-800/80 bg-[#090E1A]/50 p-4">
              <h3 className="text-xs font-semibold text-slate-200">
                Assets ({extraction.assets.length})
              </h3>
              {extraction.assets.length === 0 ? (
                <p className="mt-2 text-xs text-slate-500">No assets/ files present.</p>
              ) : (
                <ul className="mt-2 space-y-1">
                  {extraction.assets.map((asset) => (
                    <li key={asset} className="font-mono text-xs text-slate-300 break-all">
                      {asset}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </div>
      )}

      {activeTab === 'warnings' && (
        <div>
          {extraction.extraction_warnings.length === 0 ? (
            <p className="text-sm text-slate-400">No extraction warnings recorded.</p>
          ) : (
            <ul className="space-y-2">
              {extraction.extraction_warnings.map((warning, idx) => (
                <li
                  key={idx}
                  className="rounded-lg border border-amber-500/25 bg-amber-950/20 px-4 py-2.5 text-xs text-amber-100"
                >
                  {warning}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
      </section>

      <StaticDynamicAnalysisView
        scanId={extraction.scan_id}
        onAnalysisUpdated={onAnalysisUpdated}
      />
    </div>
  );
}
