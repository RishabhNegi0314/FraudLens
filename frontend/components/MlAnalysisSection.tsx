import { useEffect, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  BrainCircuit,
  Info,
  Play,
  ShieldCheck,
  ShieldAlert,
} from 'lucide-react';
import {
  fetchActiveMlModel,
  fetchScanPrediction,
  runScanMlPrediction,
} from '../api';
import type {
  ActiveMlModelResponse,
  MlFeatureVectorOutput,
  MlPredictionRecord,
  ModelRegistrySummary,
} from '../types';

interface MlAnalysisSectionProps {
  scanId: string;
  hasEvidence: boolean;
  featureVector: MlFeatureVectorOutput | null;
  onPredictionUpdated?: () => void;
}

function pct(val: number | null | undefined): string {
  if (typeof val !== 'number' || !Number.isFinite(val)) return 'N/A';
  return `${(val * 100).toFixed(1)}%`;
}

export function MlAnalysisSection({
  scanId,
  hasEvidence,
  featureVector,
  onPredictionUpdated,
}: MlAnalysisSectionProps) {
  const [modelStatus, setModelStatus] = useState<ActiveMlModelResponse | null>(null);
  const [prediction, setPrediction] = useState<MlPredictionRecord | null>(null);
  const [treeVotes, setTreeVotes] = useState<{
    benign_trees: number;
    malicious_trees: number;
    total_trees: number;
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    setTreeVotes(null);

    Promise.all([fetchActiveMlModel(), fetchScanPrediction(scanId)])
      .then(([modelRes, predRes]) => {
        if (!active) return;
        setModelStatus(modelRes);
        setPrediction(predRes.prediction);
      })
      .catch((err) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : 'Unable to load ML model or prediction.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [scanId]);

  async function handleRunClassification() {
    setRunning(true);
    setError(null);
    try {
      const res = await runScanMlPrediction(scanId);
      setPrediction(res.prediction);
      setModelStatus(res.model_summary);
      setTreeVotes(res.tree_votes ?? null);
      onPredictionUpdated?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Random Forest classification failed.');
    } finally {
      setRunning(false);
    }
  }

  const activeModel: ModelRegistrySummary | null =
    modelStatus && modelStatus.available ? modelStatus : null;
  const schemaCompatible = activeModel?.feature_schema_version === '4.0';

  const featureValueLookup = new Map<string, number>();
  if (featureVector) {
    featureVector.feature_names.forEach((name, idx) => {
      featureValueLookup.set(name, featureVector.features[idx]);
    });
  } else if (prediction && activeModel) {
    // Fallback to feature vector captured inside the persisted prediction
    activeModel.feature_importance.forEach((f) => {
      if (prediction.feature_vector[f.index] !== undefined) {
        featureValueLookup.set(f.name, prediction.feature_vector[f.index]);
      }
    });
  }

  const topFeatures = (prediction?.feature_importance ?? activeModel?.feature_importance ?? []).slice(
    0,
    12,
  );
  const maxImportance = Math.max(0.01, ...topFeatures.map((f) => f.importance));

  return (
    <div className="space-y-6">
      {/* Header & Execution Bar */}
      <div className="flex flex-col gap-4 rounded-lg border border-slate-800 bg-[#090E1A]/60 p-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <BrainCircuit className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-100">
              Supervised Random Forest Malware Classification
            </h3>
          </div>
          <p className="text-xs text-slate-400">
            {activeModel
              ? `Active Model: ${activeModel.algorithm} (${activeModel.model_version}) · Schema v${activeModel.feature_schema_version} · ${activeModel.hyperparameters.nEstimators} trees`
              : modelStatus && !modelStatus.available
                ? `Model Unavailable: ${modelStatus.reason}`
                : 'Inspecting active ML model registry...'}
          </p>
        </div>

        <button
          type="button"
          onClick={() => void handleRunClassification()}
          disabled={running || loading || !hasEvidence || !activeModel || !schemaCompatible}
          className="inline-flex min-h-[40px] items-center gap-2 rounded-lg bg-sky-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50 whitespace-nowrap shrink-0"
        >
          <Play className="h-3.5 w-3.5" aria-hidden="true" />
          {running
            ? 'Classifying...'
            : prediction
              ? 'Re-run ML Classification'
              : 'Run ML Classification'}
        </button>
      </div>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-lg border border-red-500/30 bg-red-950/20 px-4 py-3 text-xs text-red-200"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {!hasEvidence && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 px-4 py-3 text-xs text-amber-200">
          Run Static Analysis first to extract normalized Stage 4 evidence and the 24-feature input
          vector required for Random Forest inference.
        </div>
      )}

      {loading && (
        <p className="text-xs text-slate-400" aria-live="polite">
          Loading ML classification state and model evaluation metrics...
        </p>
      )}

      {/* Prediction Card */}
      {!loading && prediction && (
        <div className="space-y-4 rounded-lg border border-slate-800/90 bg-[#090E1A]/60 p-5">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
            <div className="flex items-center gap-2.5">
              {prediction.predicted_class === 'Malicious' ? (
                <ShieldAlert className="h-5 w-5 text-red-400" aria-hidden="true" />
              ) : (
                <ShieldCheck className="h-5 w-5 text-emerald-400" aria-hidden="true" />
              )}
              <div>
                <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  Predicted Class
                </p>
                <p
                  className={`text-xl font-semibold ${
                    prediction.predicted_class === 'Malicious'
                      ? 'text-red-300'
                      : 'text-emerald-300'
                  }`}
                >
                  {prediction.predicted_class}
                </p>
              </div>
            </div>

            <div className="text-right font-mono text-xs text-slate-400">
              <p>Prediction ID: {prediction.prediction_id}</p>
              <p>
                Model: {prediction.model_version} · {new Date(prediction.predicted_at).toLocaleString()}
              </p>
              {treeVotes && (
                <p className="text-sky-300 tabular-nums">
                  Tree Votes: {treeVotes.malicious_trees} Malicious / {treeVotes.benign_trees} Benign
                  ({treeVotes.total_trees} total)
                </p>
              )}
            </div>
          </div>

          {/* Probability Distribution Bars */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-emerald-300">Benign Probability</span>
                <span className="font-mono text-slate-200 tabular-nums">
                  {pct(prediction.benign_probability)}
                </span>
              </div>
              <div className="h-2.5 w-full overflow-hidden rounded bg-slate-800">
                <div
                  className="h-full bg-emerald-500 transition-all"
                  style={{ width: `${Math.round(prediction.benign_probability * 100)}%` }}
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-red-300">Malicious Probability</span>
                <span className="font-mono text-slate-200 tabular-nums">
                  {pct(prediction.malicious_probability)}
                </span>
              </div>
              <div className="h-2.5 w-full overflow-hidden rounded bg-slate-800">
                <div
                  className="h-full bg-red-500 transition-all"
                  style={{ width: `${Math.round(prediction.malicious_probability * 100)}%` }}
                />
              </div>
            </div>
          </div>

          <div className="flex items-start gap-2 rounded border border-slate-800 bg-[#0F172A]/80 px-3 py-2 text-[11px] text-slate-300">
            <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-sky-400" aria-hidden="true" />
            <span>{prediction.probability_calibration_note}</span>
          </div>
        </div>
      )}

      {/* Active Model Evaluation, Confusion Matrix, Feature Importance & Dataset Provenance */}
      {!loading && activeModel && (
        <div className="space-y-5">
          {/* Dataset Experimental / Provenance Banner */}
          {activeModel.training_dataset.is_synthetic_experimental && (
            <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/35 bg-amber-950/20 px-4 py-3 text-xs text-amber-200">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
              <div>
                <p className="font-semibold">Experimental Benchmark Notice</p>
                <p className="mt-0.5 text-amber-200/90">
                  This model was trained on the {activeModel.training_dataset.dataset_name}. It is an
                  experimental benchmark corpus and is not trained on wild Drebin, CICMalDroid 2020, or
                  AndroZoo production binaries.
                </p>
              </div>
            </div>
          )}

          {/* Evaluation Metrics Grid */}
          <div className="space-y-3 rounded-lg border border-slate-800/80 bg-[#090E1A]/50 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Held-Out Test Evaluation Metrics
              </h4>
              <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                Test N={activeModel.evaluation_metrics.test_sample_count} · Validation N=
                {activeModel.evaluation_metrics.validation_sample_count} · Train N=
                {activeModel.training_sample_count}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-7">
              {[
                { label: 'Accuracy', value: pct(activeModel.evaluation_metrics.accuracy) },
                { label: 'Precision', value: pct(activeModel.evaluation_metrics.precision) },
                { label: 'Recall', value: pct(activeModel.evaluation_metrics.recall) },
                { label: 'F1-Score', value: pct(activeModel.evaluation_metrics.f1_score) },
                {
                  label: 'ROC-AUC',
                  value:
                    activeModel.evaluation_metrics.roc_auc !== null
                      ? activeModel.evaluation_metrics.roc_auc.toFixed(3)
                      : 'N/A',
                },
                {
                  label: 'False Pos Rate',
                  value: pct(activeModel.evaluation_metrics.false_positive_rate),
                },
                {
                  label: 'False Neg Rate',
                  value: pct(activeModel.evaluation_metrics.false_negative_rate),
                },
              ].map((m) => (
                <div
                  key={m.label}
                  className="rounded-md border border-slate-800 bg-[#0F172A] p-3"
                >
                  <p className="text-[11px] text-slate-400">{m.label}</p>
                  <p className="mt-1 font-mono text-base font-semibold text-slate-100 tabular-nums">
                    {m.value}
                  </p>
                </div>
              ))}
            </div>

            <p className="text-[11px] leading-relaxed text-slate-400">
              {activeModel.evaluation_metrics.accuracy_limitation_note}
            </p>
          </div>

          {/* 2x2 Confusion Matrix + Dataset & Hyperparameters */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* Confusion Matrix */}
            <div className="space-y-3 rounded-lg border border-slate-800/80 bg-[#090E1A]/50 p-4">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Test Confusion Matrix (2×2)
              </h4>
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-center text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th scope="col" className="px-3 py-2 text-left">
                        Actual \ Predicted
                      </th>
                      <th scope="col" className="px-3 py-2">
                        Predicted Benign
                      </th>
                      <th scope="col" className="px-3 py-2">
                        Predicted Malicious
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono tabular-nums">
                    <tr>
                      <th scope="row" className="px-3 py-3 text-left font-sans text-slate-300">
                        Actual Benign
                      </th>
                      <td className="bg-emerald-950/30 px-3 py-3 text-emerald-300">
                        TN: {activeModel.evaluation_metrics.confusion_matrix.true_negative}
                      </td>
                      <td className="bg-amber-950/30 px-3 py-3 text-amber-300">
                        FP: {activeModel.evaluation_metrics.confusion_matrix.false_positive}
                      </td>
                    </tr>
                    <tr>
                      <th scope="row" className="px-3 py-3 text-left font-sans text-slate-300">
                        Actual Malicious
                      </th>
                      <td className="bg-red-950/30 px-3 py-3 text-red-300">
                        FN: {activeModel.evaluation_metrics.confusion_matrix.false_negative}
                      </td>
                      <td className="bg-emerald-950/30 px-3 py-3 text-emerald-300">
                        TP: {activeModel.evaluation_metrics.confusion_matrix.true_positive}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>

              <div className="grid grid-cols-2 gap-2 text-[11px] font-mono text-slate-400 tabular-nums">
                <div className="rounded border border-slate-800 bg-[#0F172A] px-3 py-2">
                  Benign (n={activeModel.evaluation_metrics.per_class.Benign.support}): P=
                  {pct(activeModel.evaluation_metrics.per_class.Benign.precision)} · R=
                  {pct(activeModel.evaluation_metrics.per_class.Benign.recall)} · F1=
                  {pct(activeModel.evaluation_metrics.per_class.Benign.f1_score)}
                </div>
                <div className="rounded border border-slate-800 bg-[#0F172A] px-3 py-2">
                  Malicious (n={activeModel.evaluation_metrics.per_class.Malicious.support}): P=
                  {pct(activeModel.evaluation_metrics.per_class.Malicious.precision)} · R=
                  {pct(activeModel.evaluation_metrics.per_class.Malicious.recall)} · F1=
                  {pct(activeModel.evaluation_metrics.per_class.Malicious.f1_score)}
                </div>
              </div>
            </div>

            {/* Dataset Provenance & Hyperparameters */}
            <div className="space-y-3 rounded-lg border border-slate-800/80 bg-[#090E1A]/50 p-4 text-xs">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Dataset Provenance & Forest Hyperparameters
              </h4>
              <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-[11px]">
                <div>
                  <dt className="text-slate-400">Dataset</dt>
                  <dd className="font-medium text-slate-200">
                    {activeModel.training_dataset.dataset_id}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">Unique / Raw / Duplicates Removed</dt>
                  <dd className="font-mono text-slate-200 tabular-nums">
                    {activeModel.training_dataset.unique_records_used} /{' '}
                    {activeModel.training_dataset.total_raw_records} (
                    {activeModel.training_dataset.duplicates_removed} removed)
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">Train Class Distribution</dt>
                  <dd className="font-mono text-slate-200 tabular-nums">
                    Benign: {activeModel.class_distribution.Benign} · Malicious:{' '}
                    {activeModel.class_distribution.Malicious}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">Family Groups & Seed</dt>
                  <dd className="font-mono text-slate-200 tabular-nums">
                    {activeModel.training_dataset.family_group_count} families · seed{' '}
                    {activeModel.random_seed}
                  </dd>
                </div>
                <div className="col-span-2">
                  <dt className="text-slate-400">Hyperparameters</dt>
                  <dd className="font-mono text-sky-300 tabular-nums">
                    trees={activeModel.hyperparameters.nEstimators}, maxDepth=
                    {activeModel.hyperparameters.maxDepth}, maxFeatures=
                    {activeModel.hyperparameters.maxFeatures}, minLeaf=
                    {activeModel.hyperparameters.minSamplesLeaf}, classWeight=
                    {activeModel.hyperparameters.classWeight}
                  </dd>
                </div>
                <div className="col-span-2">
                  <dt className="text-slate-400">Leakage Prevention</dt>
                  <dd className="text-slate-300">
                    {activeModel.training_dataset.leakage_prevention}
                  </dd>
                </div>
              </dl>
            </div>
          </div>

          {/* Feature Importance Chart */}
          <div className="space-y-3 rounded-lg border border-slate-800/80 bg-[#090E1A]/50 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Top Random Forest Feature Importances (MDI Gini Decrease)
              </h4>
              <span className="text-[11px] text-slate-400">
                Normalized importance across {activeModel.hyperparameters.nEstimators} CART trees
              </span>
            </div>

            <div className="space-y-2" role="list" aria-label="Feature importance bars">
              {topFeatures.map((feat) => {
                const widthPct = Math.max(2, Math.round((feat.importance / maxImportance) * 100));
                const scanVal = featureValueLookup.get(feat.name);
                return (
                  <div
                    key={feat.name}
                    role="listitem"
                    className="grid grid-cols-1 items-center gap-2 text-xs sm:grid-cols-12"
                  >
                    <div className="truncate font-mono text-[11px] text-slate-200 sm:col-span-5">
                      {feat.name}
                    </div>
                    <div className="sm:col-span-5">
                      <div className="h-2.5 w-full overflow-hidden rounded bg-slate-800">
                        <div
                          className="h-full bg-sky-500"
                          style={{ width: `${widthPct}%` }}
                        />
                      </div>
                    </div>
                    <div className="flex justify-between font-mono text-[11px] text-slate-400 tabular-nums sm:col-span-2 sm:justify-end sm:gap-3">
                      <span>{(feat.importance * 100).toFixed(1)}%</span>
                      {scanVal !== undefined && (
                        <span className="text-sky-300">val={scanVal}</span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Explicit Limitations */}
          <div className="space-y-2 rounded-lg border border-slate-800/80 bg-[#090E1A]/50 p-4 text-xs">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Model Scope & Limitations
            </h4>
            <ul className="list-disc space-y-1 pl-5 text-[11px] text-slate-400">
              {activeModel.limitations.map((lim, idx) => (
                <li key={idx}>{lim}</li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}
