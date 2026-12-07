import { AlertCircle, CheckCircle2, Clock, RefreshCw } from 'lucide-react';
import type { HealthResponse } from '../types';

interface OverviewSectionProps {
  health: HealthResponse | null;
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
  onNavigateUpload: () => void;
}

export function OverviewSection({
  health,
  loading,
  error,
  onRefresh,
  onNavigateUpload,
}: OverviewSectionProps) {
  if (loading && !health) {
    return (
      <div className="space-y-6" aria-busy="true" aria-label="Loading security overview">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {[0, 1, 2, 3].map((item) => (
            <div
              key={item}
              className="h-28 rounded-xl border border-slate-800/80 bg-[#0F172A] p-5"
            >
              <div className="h-3 w-24 rounded bg-slate-800" />
              <div className="mt-4 h-7 w-20 rounded bg-slate-800" />
            </div>
          ))}
        </div>
        <div className="h-64 rounded-xl border border-slate-800/80 bg-[#0F172A] p-6" />
      </div>
    );
  }

  if (error && !health) {
    return (
      <section
        role="alert"
        className="rounded-xl border border-red-500/30 bg-[#0F172A] p-6"
      >
        <div className="flex items-start gap-3">
          <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-red-400" aria-hidden="true" />
          <div className="space-y-3">
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                Backend Health Check Failed
              </h2>
              <p className="mt-1 text-sm text-slate-300">{error}</p>
            </div>
            <button
              type="button"
              onClick={onRefresh}
              className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm font-medium text-slate-100 transition-colors hover:bg-slate-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-400 whitespace-nowrap shrink-0"
            >
              <RefreshCw className="h-4 w-4" aria-hidden="true" />
              Retry Connection
            </button>
          </div>
        </div>
      </section>
    );
  }

  const scanCount = health?.database.scanCount ?? 0;
  const maxApkMb = health?.environment.maxApkSizeMb ?? 50;
  const geminiReady = health?.environment.geminiApiKeyConfigured ?? false;

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-4 border-b border-slate-800/80 pb-6 sm:flex-row sm:items-end sm:justify-between">
        <div className="max-w-2xl space-y-1.5">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50 [text-wrap:balance]">
            Security Overview
          </h1>
          <p className="text-sm leading-relaxed text-slate-400">
            Live backend connectivity, SQLite persistence status, and module readiness across the
            FraudLens APK analysis pipeline. Metrics below reflect verified system state only.
          </p>
        </div>
        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-slate-700/80 bg-[#0F172A] px-4 py-2 text-sm font-medium text-slate-200 transition-colors hover:bg-slate-800 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-400 whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            Refresh Status
          </button>
        </div>
      </div>

      <section aria-label="System Metrics" className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800/90 bg-[#0F172A] p-5">
          <p className="text-xs font-medium text-slate-400">Backend API</p>
          <div className="mt-2.5 flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
            <span className="text-lg font-semibold text-slate-100">
              {health?.status === 'ok' ? 'Healthy (HTTP 200)' : 'Degraded'}
            </span>
          </div>
          <p className="mt-2 font-mono text-xs text-slate-400 tabular-nums">
            {health?.environment.runtime ?? 'node-express-vite'}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800/90 bg-[#0F172A] p-5">
          <p className="text-xs font-medium text-slate-400">Recorded APK Scans</p>
          <p className="mt-2.5 font-mono text-2xl font-semibold text-slate-50 tabular-nums">
            {scanCount}
          </p>
          <p className="mt-2 text-xs text-slate-400">
            SQLite store · {health?.database.connected ? 'Connected' : 'Disconnected'}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800/90 bg-[#0F172A] p-5">
          <p className="text-xs font-medium text-slate-400">Pipeline Foundation</p>
          <p className="mt-2.5 font-mono text-2xl font-semibold text-slate-50 tabular-nums">
            Stage {health?.currentStage ?? 1}
          </p>
          <p className="mt-2 text-xs text-slate-400">
            Upload limit {maxApkMb} MB per APK
          </p>
        </div>

        <div className="rounded-xl border border-slate-800/90 bg-[#0F172A] p-5">
          <p className="text-xs font-medium text-slate-400">Gemini API Key</p>
          <div className="mt-2.5 flex items-center gap-2">
            {geminiReady ? (
              <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
            ) : (
              <Clock className="h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
            )}
            <span className="text-lg font-semibold text-slate-100">
              {geminiReady ? 'Configured' : 'Not Configured'}
            </span>
          </div>
          <p className="mt-2 text-xs text-slate-400">
            Server-side secret check for Stages 6–7
          </p>
        </div>
      </section>

      <section aria-labelledby="pipeline-readiness-heading" className="rounded-xl border border-slate-800/90 bg-[#0F172A]">
        <div className="flex flex-col gap-2 border-b border-slate-800/80 px-6 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 id="pipeline-readiness-heading" className="text-base font-semibold text-slate-100">
              Subsystem Readiness
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Decoupled backend modules reported by GET /api/health
            </p>
          </div>
          <button
            type="button"
            onClick={onNavigateUpload}
            className="inline-flex min-h-[40px] items-center justify-center rounded-lg bg-sky-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-sky-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-400 whitespace-nowrap shrink-0"
          >
            Inspect APK Upload
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-slate-800/80 text-xs font-medium text-slate-400">
                <th scope="col" className="px-6 py-3">Module</th>
                <th scope="col" className="px-6 py-3">Target Stage</th>
                <th scope="col" className="px-6 py-3">Status</th>
                <th scope="col" className="px-6 py-3">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {(health?.modules ?? []).map((mod) => (
                <tr key={mod.module} className="transition-colors hover:bg-slate-800/30">
                  <td className="px-6 py-3.5 font-mono text-xs font-medium text-slate-200 whitespace-nowrap">
                    {mod.module}
                  </td>
                  <td className="px-6 py-3.5 text-xs text-slate-300 whitespace-nowrap tabular-nums">
                    {mod.stage}
                  </td>
                  <td className="px-6 py-3.5 text-xs whitespace-nowrap">
                    {mod.ready ? (
                      <span className="inline-flex items-center gap-1.5 font-medium text-emerald-400">
                        <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        Active
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 font-medium text-amber-400">
                        <Clock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        Pending Implementation
                      </span>
                    )}
                  </td>
                  <td className="px-6 py-3.5 text-xs text-slate-400">
                    {mod.summary}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
