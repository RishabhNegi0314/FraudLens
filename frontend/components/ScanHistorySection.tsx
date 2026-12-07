import { useMemo, useState } from 'react';
import { AlertCircle, Eye, History, RefreshCw, Search } from 'lucide-react';
import { fetchScanDetail } from '../api';
import type { ScanRecordDetail, ScanRecordSummary } from '../types';
import { ExtractionReportView } from './ExtractionReportView';

interface ScanHistorySectionProps {
  scans: ScanRecordSummary[];
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
  onNavigateUpload: () => void;
}

export function ScanHistorySection({
  scans,
  loading,
  error,
  onRefresh,
  onNavigateUpload,
}: ScanHistorySectionProps) {
  const [query, setQuery] = useState('');
  const [selectedDetail, setSelectedDetail] = useState<ScanRecordDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const filteredScans = useMemo(() => {
    const term = query.trim().toLowerCase();
    if (!term) return scans;
    return scans.filter((scan) => {
      return (
        scan.file_name.toLowerCase().includes(term) ||
        (scan.package_name ?? '').toLowerCase().includes(term) ||
        scan.sha256.toLowerCase().includes(term) ||
        scan.scan_id.toLowerCase().includes(term)
      );
    });
  }, [scans, query]);

  async function handleInspectScan(scanId: string) {
    setDetailLoading(true);
    setDetailError(null);
    try {
      const detail = await fetchScanDetail(scanId);
      setSelectedDetail(detail);
    } catch (err) {
      setDetailError(
        err instanceof Error ? err.message : 'Unable to load extraction report.',
      );
    } finally {
      setDetailLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 border-b border-slate-800/80 pb-6 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50 [text-wrap:balance]">
            Scan History
          </h1>
          <p className="mt-1.5 text-sm text-slate-400">
            Persisted APK assessments loaded directly from the SQLite database.
          </p>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-slate-700/80 bg-[#0F172A] px-4 py-2 text-sm font-medium text-slate-200 transition-colors hover:bg-slate-800 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-400 whitespace-nowrap shrink-0"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          Refresh History
        </button>
      </div>

      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative max-w-sm flex-1">
          <label htmlFor="scan-history-search" className="sr-only">
            Filter scan history
          </label>
          <Search
            className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400"
            aria-hidden="true"
          />
          <input
            id="scan-history-search"
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by file, package, or SHA-256"
            className="min-h-[40px] w-full rounded-lg border border-slate-800 bg-[#0F172A] py-2 pr-3 pl-9 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
          />
        </div>
        <p className="font-mono text-xs text-slate-400 tabular-nums">
          {filteredScans.length} {filteredScans.length === 1 ? 'record' : 'records'}
        </p>
      </div>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-red-500/30 bg-[#0F172A] p-5 text-sm text-red-200"
        >
          <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-red-400" aria-hidden="true" />
          <div className="space-y-2">
            <p>{error}</p>
            <button
              type="button"
              onClick={onRefresh}
              className="inline-flex min-h-[36px] items-center rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 hover:bg-slate-700"
            >
              Retry
            </button>
          </div>
        </div>
      )}

      {!error && loading && scans.length === 0 && (
        <div
          aria-busy="true"
          aria-label="Loading scan history"
          className="rounded-xl border border-slate-800/90 bg-[#0F172A] p-6"
        >
          <div className="space-y-3">
            {[0, 1, 2].map((row) => (
              <div key={row} className="h-10 rounded bg-slate-800/70" />
            ))}
          </div>
        </div>
      )}

      {!error && !loading && filteredScans.length === 0 && (
        <section className="flex flex-col items-center justify-center rounded-xl border border-slate-800/90 bg-[#0F172A] px-6 py-14 text-center">
          <History className="h-9 w-9 text-slate-500" aria-hidden="true" />
          <h2 className="mt-4 text-base font-semibold text-slate-100">
            {scans.length === 0 ? 'No APK scans recorded yet' : 'No matching scans'}
          </h2>
          <p className="mt-1.5 max-w-md text-sm text-slate-400">
            {scans.length === 0
              ? 'The SQLite scan archive is currently empty. Upload an Android APK to extract manifest, DEX, and certificate metadata.'
              : 'Adjust your search query to inspect available scan records.'}
          </p>
          {scans.length === 0 && (
            <button
              type="button"
              onClick={onNavigateUpload}
              className="mt-5 inline-flex min-h-[40px] items-center justify-center rounded-lg bg-sky-600 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-sky-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-400 whitespace-nowrap shrink-0"
            >
              Go to APK Upload
            </button>
          )}
        </section>
      )}

      {!error && filteredScans.length > 0 && (
        <div className="overflow-x-auto rounded-xl border border-slate-800/90 bg-[#0F172A]">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-slate-800/80 text-xs font-medium text-slate-400">
                <th scope="col" className="px-5 py-3">File Name</th>
                <th scope="col" className="px-5 py-3">Package</th>
                <th scope="col" className="px-5 py-3">SHA-256</th>
                <th scope="col" className="px-5 py-3">Extraction Status</th>
                <th scope="col" className="px-5 py-3">ML Classification</th>
                <th scope="col" className="px-5 py-3">Created</th>
                <th scope="col" className="px-5 py-3 text-right">Report</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filteredScans.map((scan) => (
                <tr key={scan.scan_id} className="transition-colors hover:bg-slate-800/30">
                  <td className="px-5 py-3 font-medium text-slate-100 whitespace-nowrap">
                    {scan.file_name}
                  </td>
                  <td className="px-5 py-3 font-mono text-xs text-slate-300 whitespace-nowrap">
                    {scan.package_name ?? 'Unavailable'}
                  </td>
                  <td className="px-5 py-3 font-mono text-xs text-slate-400 whitespace-nowrap">
                    {scan.sha256.slice(0, 12)}...
                  </td>
                  <td className="px-5 py-3 text-xs text-slate-300 whitespace-nowrap">
                    {scan.status}
                  </td>
                  <td className="px-5 py-3 font-mono text-xs whitespace-nowrap">
                    {scan.ml_prediction ? (
                      <span
                        className={
                          scan.ml_prediction === 'Malicious'
                            ? 'text-red-300 font-semibold'
                            : 'text-emerald-300 font-semibold'
                        }
                      >
                        {scan.ml_prediction}
                      </span>
                    ) : (
                      <span className="text-slate-500">Not run</span>
                    )}
                  </td>
                  <td className="px-5 py-3 font-mono text-xs text-slate-400 tabular-nums whitespace-nowrap">
                    {new Date(scan.created_at).toLocaleString()}
                  </td>
                  <td className="px-5 py-3 text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => void handleInspectScan(scan.scan_id)}
                      className="inline-flex min-h-[34px] items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800/70 px-3 py-1 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700"
                    >
                      <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                      Inspect
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {detailLoading && (
        <p className="text-xs text-slate-400" aria-live="polite">
          Loading scan extraction report...
        </p>
      )}

      {detailError && (
        <div
          role="alert"
          className="rounded-lg border border-red-500/30 bg-red-950/20 px-4 py-3 text-sm text-red-200"
        >
          {detailError}
        </div>
      )}

      {selectedDetail?.extraction && (
        <ExtractionReportView
          extraction={selectedDetail.extraction}
          onAnalysisUpdated={onRefresh}
        />
      )}
    </div>
  );
}
