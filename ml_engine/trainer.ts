import crypto from 'node:crypto';
import {
  buildExperimentalBenchmarkDataset,
  prepareDatasetSplits,
  type LabeledDatasetSample,
} from './dataset';
import { evaluateModelOnSplit } from './evaluator';
import { ML_FEATURE_DEFINITIONS, ML_FEATURE_SCHEMA_VERSION } from './featureExtractor';
import { trainRandomForest } from './randomForest';
import type {
  PersistedRandomForestModel,
  RandomForestHyperparameters,
} from './types';

export interface TrainPipelineOptions {
  samples?: LabeledDatasetSample[];
  datasetId?: string;
  datasetName?: string;
  datasetType?: 'experimental_synthetic_benchmark' | 'external_adapted_dataset';
  isSyntheticExperimental?: boolean;
  license?: string;
  sourceNotes?: string;
  unmappedFeatures?: string[];
  randomSeed?: number;
  modelVersion?: string;
  modelId?: string;
  candidateGrid?: RandomForestHyperparameters[];
}

export interface TrainingRunReport {
  model: PersistedRandomForestModel;
  candidate_results: Array<{
    hyperparameters: RandomForestHyperparameters;
    validation_f1: number;
    validation_roc_auc: number | null;
    validation_accuracy: number;
    selected: boolean;
  }>;
}

export function buildDefaultCandidateGrid(randomSeed: number): RandomForestHyperparameters[] {
  const mtry = Math.max(4, Math.floor(Math.sqrt(ML_FEATURE_DEFINITIONS.length)));
  return [
    {
      nEstimators: 45,
      maxDepth: 5,
      minSamplesSplit: 4,
      minSamplesLeaf: 2,
      maxFeatures: mtry,
      bootstrap: true,
      classWeight: 'balanced',
      randomSeed,
    },
    {
      nEstimators: 65,
      maxDepth: 6,
      minSamplesSplit: 3,
      minSamplesLeaf: 1,
      maxFeatures: mtry + 1,
      bootstrap: true,
      classWeight: 'balanced',
      randomSeed,
    },
    {
      nEstimators: 85,
      maxDepth: 8,
      minSamplesSplit: 2,
      minSamplesLeaf: 1,
      maxFeatures: mtry + 1,
      bootstrap: true,
      classWeight: 'balanced',
      randomSeed,
    },
  ];
}

/**
 * Trains a supervised RandomForestClassifier using strict Train -> Validation -> Held-Out Test separation:
 * 1. Deduplicates exact records and splits by family_group with zero family overlap.
 * 2. Evaluates candidate hyperparameter configs strictly on the Validation split.
 * 3. Evaluates the selected final model once on the Held-Out Test split.
 */
export function trainAndEvaluateRandomForest(
  options?: TrainPipelineOptions,
): TrainingRunReport {
  const randomSeed = options?.randomSeed ?? 20261206;
  const rawSamples = options?.samples ?? buildExperimentalBenchmarkDataset(randomSeed);

  const splits = prepareDatasetSplits(rawSamples, {
    datasetId: options?.datasetId,
    datasetName: options?.datasetName,
    datasetType: options?.datasetType,
    isSyntheticExperimental: options?.isSyntheticExperimental,
    license: options?.license,
    sourceNotes: options?.sourceNotes,
    unmappedFeatures: options?.unmappedFeatures,
    randomSeed,
  });

  if (splits.train.length < 4 || splits.validation.length < 2 || splits.test.length < 2) {
    throw new Error(
      `Insufficient split sizes for training/validation/test: train=${splits.train.length}, val=${splits.validation.length}, test=${splits.test.length}.`,
    );
  }

  const candidates = options?.candidateGrid ?? buildDefaultCandidateGrid(randomSeed);
  const candidateEvaluations: Array<{
    hyperparameters: RandomForestHyperparameters;
    validation_f1: number;
    validation_roc_auc: number | null;
    validation_accuracy: number;
    trees: ReturnType<typeof trainRandomForest>['trees'];
    feature_importance: ReturnType<typeof trainRandomForest>['feature_importance'];
  }> = [];

  for (const params of candidates) {
    const trained = trainRandomForest(splits.train, params);
    const valMetrics = evaluateModelOnSplit(
      trained.trees,
      splits.validation,
      splits.validation.length,
    );
    candidateEvaluations.push({
      hyperparameters: params,
      validation_f1: valMetrics.f1_score,
      validation_roc_auc: valMetrics.roc_auc,
      validation_accuracy: valMetrics.accuracy,
      trees: trained.trees,
      feature_importance: trained.feature_importance,
    });
  }

  // Select best configuration ONLY via Validation metrics (never looking at held-out test set)
  let bestIdx = 0;
  for (let i = 1; i < candidateEvaluations.length; i++) {
    const cur = candidateEvaluations[i];
    const best = candidateEvaluations[bestIdx];
    const curAuc = cur.validation_roc_auc ?? 0;
    const bestAuc = best.validation_roc_auc ?? 0;

    if (
      cur.validation_f1 > best.validation_f1 ||
      (cur.validation_f1 === best.validation_f1 && curAuc > bestAuc) ||
      (cur.validation_f1 === best.validation_f1 &&
        curAuc === bestAuc &&
        cur.validation_accuracy > best.validation_accuracy)
    ) {
      bestIdx = i;
    }
  }

  const chosen = candidateEvaluations[bestIdx];
  const heldOutTestMetrics = evaluateModelOnSplit(
    chosen.trees,
    splits.test,
    splits.validation.length,
  );

  const modelVersion = options?.modelVersion ?? 'rf-v4.0-exp1';
  const modelId =
    options?.modelId ??
    `rf_${modelVersion.replace(/[^a-zA-Z0-9_-]/g, '_')}_${crypto
      .createHash('sha256')
      .update(`${randomSeed}|${splits.provenance.dataset_id}|${chosen.trees.length}`)
      .digest('hex')
      .slice(0, 8)}`;

  const limitations: string[] = [
    splits.provenance.is_synthetic_experimental
      ? 'Trained on FraudLens Experimental Benchmark Corpus (binary APK pipeline anchors + parameterized archetypes), NOT wild Drebin/CICMalDroid/AndroZoo binaries. Metrics reflect benchmark separation and do not prove real-world wild malware generalization.'
      : 'External dataset records were mapped into the 24-feature FraudLens schema; dataset-specific unmapped features (e.g., raw syscall histograms or call graphs) are excluded.',
    'Model operates strictly on the 24 Stage 4 normalized aggregate features; it cannot inspect raw opcode sequences, cryptographic certificate validity, or unparsed native ELF binaries.',
    'Class probabilities represent uncalibrated mean leaf vote proportions across CART trees rather than Platt-scaled or isotonic-calibrated posterior probabilities.',
    'Static-only scans set dynamic_analysis_available=0 and dynamic counts to 0, which limits visibility into runtime-loaded payloads unless a sandbox dynamic report is imported.',
  ];

  const trainClassDist = {
    Benign: splits.train.filter((s) => s.label === 'Benign').length,
    Malicious: splits.train.filter((s) => s.label === 'Malicious').length,
  };

  const model: PersistedRandomForestModel = {
    model_id: modelId,
    model_version: modelVersion,
    algorithm: 'RandomForestClassifier',
    implementation: 'FraudLens Pure TypeScript CART Random Forest (Gini Impurity + Bootstrap)',
    feature_schema_version: ML_FEATURE_SCHEMA_VERSION,
    feature_names: ML_FEATURE_DEFINITIONS.map((d) => d.name),
    classes: ['Benign', 'Malicious'],
    training_dataset: splits.provenance,
    training_sample_count: splits.train.length,
    class_distribution: trainClassDist,
    hyperparameters: chosen.hyperparameters,
    evaluation_metrics: heldOutTestMetrics,
    feature_importance: chosen.feature_importance,
    trained_at: new Date().toISOString(),
    random_seed: randomSeed,
    limitations,
    trees: chosen.trees,
  };

  return {
    model,
    candidate_results: candidateEvaluations.map((c, idx) => ({
      hyperparameters: c.hyperparameters,
      validation_f1: c.validation_f1,
      validation_roc_auc: c.validation_roc_auc,
      validation_accuracy: c.validation_accuracy,
      selected: idx === bestIdx,
    })),
  };
}
