import { useCallback, useEffect, useState } from 'react';
import { History, LayoutDashboard, Menu, Shield, Upload, X } from 'lucide-react';
import { fetchHealth, fetchScans } from './api';
import { OverviewSection } from './components/OverviewSection';
import { ScanHistorySection } from './components/ScanHistorySection';
import { UploadSection } from './components/UploadSection';
import type { DashboardTab, HealthResponse, ScanRecordSummary } from './types';

const NAV_ITEMS: Array<{ id: DashboardTab; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Security Overview', icon: LayoutDashboard },
  { id: 'upload', label: 'APK Upload', icon: Upload },
  { id: 'history', label: 'Scan History', icon: History },
];

export function FraudLensApp() {
  const [activeTab, setActiveTab] = useState<DashboardTab>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthLoading, setHealthLoading] = useState(true);
  const [healthError, setHealthError] = useState<string | null>(null);

  const [scans, setScans] = useState<ScanRecordSummary[]>([]);
  const [scansLoading, setScansLoading] = useState(true);
  const [scansError, setScansError] = useState<string | null>(null);

  const loadHealth = useCallback(async () => {
    setHealthLoading(true);
    setHealthError(null);
    try {
      const data = await fetchHealth();
      setHealth(data);
    } catch (err) {
      setHealthError(err instanceof Error ? err.message : 'Unable to fetch backend health');
    } finally {
      setHealthLoading(false);
    }
  }, []);

  const loadScans = useCallback(async () => {
    setScansLoading(true);
    setScansError(null);
    try {
      const data = await fetchScans();
      setScans(data.scans);
    } catch (err) {
      setScansError(err instanceof Error ? err.message : 'Unable to fetch scan history');
    } finally {
      setScansLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadHealth();
    void loadScans();
  }, [loadHealth, loadScans]);

  const activeNavLabel = NAV_ITEMS.find((item) => item.id === activeTab)?.label ?? 'Security Overview';

  function handleSelectTab(tab: DashboardTab) {
    setActiveTab(tab);
    setMobileMenuOpen(false);
  }

  return (
    <div className="min-h-screen bg-[#090E1A] text-slate-100 lg:flex">
      {/* Desktop Sidebar */}
      <aside
        aria-label="Primary sidebar"
        className="hidden w-60 shrink-0 flex-col border-r border-slate-800/80 bg-[#0B1222] lg:flex"
      >
        <div className="flex h-16 items-center gap-2.5 border-b border-slate-800/80 px-5">
          <Shield className="h-5 w-5 shrink-0 text-sky-400" aria-hidden="true" />
          <span className="text-lg font-bold tracking-tight text-slate-50 whitespace-nowrap">
            FraudLens
          </span>
        </div>

        <nav aria-label="Dashboard sections" className="flex-1 space-y-1 p-3">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelectTab(item.id)}
                aria-current={isActive ? 'page' : undefined}
                className={`flex min-h-[42px] w-full items-center gap-3 rounded-lg px-3.5 py-2.5 text-left text-sm font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-400 whitespace-nowrap ${
                  isActive
                    ? 'bg-sky-500/12 text-sky-300'
                    : 'text-slate-300 hover:bg-slate-800/60 hover:text-slate-100'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-800/80 px-5 py-4 text-xs text-slate-400">
          <p className="font-medium text-slate-300">Android APK Analysis</p>
          <p className="mt-0.5">Static · ML · Threat RAG</p>
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden" role="dialog" aria-modal="true" aria-label="Navigation menu">
          <div
            className="fixed inset-0 bg-black/60"
            onClick={() => setMobileMenuOpen(false)}
          />
          <div className="relative z-10 flex w-64 flex-col border-r border-slate-800 bg-[#0B1222]">
            <div className="flex h-16 items-center justify-between border-b border-slate-800 px-5">
              <div className="flex items-center gap-2.5">
                <Shield className="h-5 w-5 text-sky-400" aria-hidden="true" />
                <span className="text-lg font-bold text-slate-50">FraudLens</span>
              </div>
              <button
                type="button"
                aria-label="Close navigation menu"
                onClick={() => setMobileMenuOpen(false)}
                className="inline-flex h-10 w-10 items-center justify-center rounded-lg text-slate-300 hover:bg-slate-800"
              >
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>
            <nav aria-label="Mobile dashboard sections" className="space-y-1 p-3">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const isActive = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleSelectTab(item.id)}
                    aria-current={isActive ? 'page' : undefined}
                    className={`flex min-h-[44px] w-full items-center gap-3 rounded-lg px-3.5 py-2.5 text-left text-sm font-medium transition-colors whitespace-nowrap ${
                      isActive
                        ? 'bg-sky-500/12 text-sky-300'
                        : 'text-slate-300 hover:bg-slate-800/60 hover:text-slate-100'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </div>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-16 items-center justify-between gap-4 border-b border-slate-800/80 bg-[#0B1222]/80 px-4 sm:px-8">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              aria-label="Open navigation menu"
              aria-expanded={mobileMenuOpen}
              onClick={() => setMobileMenuOpen(true)}
              className="inline-flex h-10 w-10 items-center justify-center rounded-lg border border-slate-800 text-slate-300 hover:bg-slate-800 lg:hidden"
            >
              <Menu className="h-5 w-5" aria-hidden="true" />
            </button>
            <div className="flex items-center gap-2 text-sm text-slate-400 truncate">
              <span className="font-semibold text-slate-200 lg:hidden">FraudLens</span>
              <span className="lg:hidden" aria-hidden="true">/</span>
              <span className="text-slate-300 truncate">{activeNavLabel}</span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => handleSelectTab('upload')}
            className="inline-flex min-h-[40px] items-center gap-2 rounded-lg bg-sky-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-sky-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-400 whitespace-nowrap shrink-0"
          >
            <Upload className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Upload APK</span>
          </button>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-8 sm:px-8">
          {activeTab === 'overview' && (
            <OverviewSection
              health={health}
              loading={healthLoading}
              error={healthError}
              onRefresh={() => void loadHealth()}
              onNavigateUpload={() => handleSelectTab('upload')}
            />
          )}

          {activeTab === 'upload' && (
            <UploadSection
              maxApkSizeMb={health?.environment.maxApkSizeMb ?? 50}
              onUploadComplete={() => {
                void loadHealth();
                void loadScans();
              }}
            />
          )}

          {activeTab === 'history' && (
            <ScanHistorySection
              scans={scans}
              loading={scansLoading}
              error={scansError}
              onRefresh={() => void loadScans()}
              onNavigateUpload={() => handleSelectTab('upload')}
            />
          )}
        </main>
      </div>
    </div>
  );
}
