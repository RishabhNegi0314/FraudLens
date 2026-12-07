import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  getActiveMlModelSummary,
  insertMlPrediction,
  registerMlModel,
} from '../database/db';
import {
  ML_FEATURE_DEFINITIONS,
  ML_FEATURE_SCHEMA_VERSION,
  type MlFeatureVectorOutput,
} from './featureExtractor';
import {
  IncompatibleFeatureSchemaError,
  validateFeatureVectorInput,
} from './featureValidator';
import { predictRandomForest } from './randomForest';
import { trainAndEvaluateRandomForest } from './trainer';
import type {
  MlPredictionRecord,
  ModelRegistrySummary,
  PersistedRandomForestModel,
} from './types';

export class ModelUnavailableError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 503) {
    super(message);
    this.name = 'ModelUnavailableError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export function resolveModelsDir(overrideDir?: string): string {
  if (overrideDir && overrideDir.trim().length > 0) {
    return path.resolve(overrideDir);
  }
  if (process.env.FRAUDLENS_MODELS_DIR && process.env.FRAUDLENS_MODELS_DIR.trim().length > 0) {
    return path.resolve(process.env.FRAUDLENS_MODELS_DIR);
  }
  return path.resolve(process.cwd(), 'models');
}

function resolveArtifactPath(summaryArtifactPath: string, overrideDir?: string): string {
  if (overrideDir && overrideDir.trim().length > 0) {
    return path.join(resolveModelsDir(overrideDir), path.basename(summaryArtifactPath));
  }
  if (fs.existsSync(summaryArtifactPath)) {
    return summaryArtifactPath;
  }
  return path.join(resolveModelsDir(), path.basename(summaryArtifactPath));
}

export function saveModelArtifactAndRegister(
  model: PersistedRandomForestModel,
  options?: { modelsDir?: string; activate?: boolean },
): ModelRegistrySummary {
  const dir = resolveModelsDir(options?.modelsDir);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }

  const safeFile = `${model.model_id.replace(/[^a-zA-Z0-9._-]/g, '_')}.json`;
  const targetPath = path.join(dir, safeFile);
  const tempPath = path.join(dir, `${safeFile}.${process.pid}.tmp`);

  fs.writeFileSync(tempPath, JSON.stringify(model, null, 2), 'utf8');
  fs.renameSync(tempPath, targetPath);

  return registerMlModel(model, targetPath, options?.activate ?? true);
}

export function loadModelFromPath(artifactPath: string): PersistedRandomForestModel {
  if (!fs.existsSync(artifactPath)) {
    throw new ModelUnavailableError(
      'MODEL_ARTIFACT_MISSING',
      `Registered Random Forest artifact file does not exist at "${artifactPath}". Refusing fallback prediction.`,
      503,
    );
  }

  let parsed: PersistedRandomForestModel;
  try {
    const raw = fs.readFileSync(artifactPath, 'utf8');
    parsed = JSON.parse(raw) as PersistedRandomForestModel;
  } catch (err) {
    throw new ModelUnavailableError(
      'MODEL_ARTIFACT_CORRUPTED',
      `Failed to parse model artifact at "${artifactPath}": ${
        err instanceof Error ? err.message : 'invalid JSON'
      }`,
      503,
    );
  }

  if (parsed.algorithm !== 'RandomForestClassifier') {
    throw new ModelUnavailableError(
      'UNSUPPORTED_MODEL_ALGORITHM',
      `Expected RandomForestClassifier artifact, got "${String(parsed.algorithm)}".`,
      503,
    );
  }

  if (!Array.isArray(parsed.trees) || parsed.trees.length === 0) {
    throw new ModelUnavailableError(
      'MODEL_TREES_MISSING',
      'Model artifact contains no trained decision trees.',
      503,
    );
  }

  if (
    typeof parsed.training_sample_count !== 'number' ||
    parsed.training_sample_count < 2
  ) {
    throw new ModelUnavailableError(
      'MODEL_UNTRAINED',
      'Model artifact lacks valid training_sample_count metadata.',
      503,
    );
  }

  if (parsed.feature_schema_version !== ML_FEATURE_SCHEMA_VERSION) {
    throw new IncompatibleFeatureSchemaError(
      'MODEL_SCHEMA_MISMATCH',
      `Model expects feature schema v${parsed.feature_schema_version}, which is incompatible with runtime schema v${ML_FEATURE_SCHEMA_VERSION}.`,
      422,
    );
  }

  if (
    !Array.isArray(parsed.feature_names) ||
    parsed.feature_names.length !== ML_FEATURE_DEFINITIONS.length ||
    parsed.feature_names.some((name, idx) => name !== ML_FEATURE_DEFINITIONS[idx].name)
  ) {
    throw new IncompatibleFeatureSchemaError(
      'MODEL_FEATURE_ORDER_MISMATCH',
      'Model artifact feature_names do not match Stage 4 ML_FEATURE_DEFINITIONS.',
      422,
    );
  }

  return parsed;
}

export function loadActiveModel(options?: { modelsDir?: string }): {
  summary: ModelRegistrySummary;
  model: PersistedRandomForestModel;
} {
  const summary = getActiveMlModelSummary();
  if (!summary) {
    throw new ModelUnavailableError(
      'NO_ACTIVE_MODEL',
      'No trained Random Forest model is currently registered. Train or register a model before running ML classification.',
      503,
    );
  }

  const candidatePath = resolveArtifactPath(summary.artifact_path, options?.modelsDir);
  const model = loadModelFromPath(candidatePath);
  return { summary, model };
}

export function getActiveModelRegistryStatus(options?: { modelsDir?: string }):
  | ModelRegistrySummary
  | { available: false; reason: string } {
  const summary = getActiveMlModelSummary();
  if (!summary) {
    return {
      available: false,
      reason: 'No trained Random Forest model is registered in SQLite ml_models.',
    };
  }

  const candidatePath = resolveArtifactPath(summary.artifact_path, options?.modelsDir);

  try {
    loadModelFromPath(candidatePath);
    return {
      ...summary,
      artifact_path: candidatePath,
    };
  } catch (err) {
    return {
      available: false,
      reason:
        err instanceof Error
          ? err.message
          : `Registered model artifact invalid or missing at ${candidatePath}`,
    };
  }
}

export interface BootstrapModelResult {
  action: 'verified_existing' | 'registered_existing_artifact' | 'trained_and_registered';
  summary: ModelRegistrySummary;
}

/**
 * Ensures SQLite ml_models is synchronized with a genuine, verified trained Random Forest artifact
 * when the FraudLens server boots (e.g., after a fresh deploy or uncheckpointed DB reset):
 * 1. If an active model in SQLite passes full artifact + schema verification, keep it.
 * 2. Else, inspect models/*.json for a valid pre-trained RandomForestClassifier artifact and register it.
 * 3. Else, execute genuine trainAndEvaluateRandomForest() training and save+register the new model.
 */
export function bootstrapActiveModelOnStartup(options?: {
  modelsDir?: string;
  randomSeed?: number;
}): BootstrapModelResult {
  const existing = getActiveModelRegistryStatus({ modelsDir: options?.modelsDir });
  if (existing.available) {
    return {
      action: 'verified_existing',
      summary: existing,
    };
  }

  const dir = resolveModelsDir(options?.modelsDir);
  if (fs.existsSync(dir)) {
    const candidates = fs
      .readdirSync(dir)
      .filter((name) => name.endsWith('.json'))
      .map((name) => path.join(dir, name))
      .sort()
      .reverse();

    for (const filePath of candidates) {
      try {
        const model = loadModelFromPath(filePath);
        const summary = registerMlModel(model, filePath, true);
        return {
          action: 'registered_existing_artifact',
          summary,
        };
      } catch {
        // Ignore non-matching or corrupted JSON files in models directory
      }
    }
  }

  const run = trainAndEvaluateRandomForest({ randomSeed: options?.randomSeed });
  const summary = saveModelArtifactAndRegister(run.model, {
    modelsDir: options?.modelsDir,
    activate: true,
  });
  return {
    action: 'trained_and_registered',
    summary,
  };
}

export interface RunInferenceResult {
  prediction: MlPredictionRecord;
  model_summary: ModelRegistrySummary;
  tree_votes: {
    benign_trees: number;
    malicious_trees: number;
    total_trees: number;
  };
}

export function runMlInferenceForScan(params: {
  scanId: string;
  featureOutput: MlFeatureVectorOutput;
  modelsDir?: string;
}): RunInferenceResult {
  const { summary, model } = loadActiveModel({ modelsDir: params.modelsDir });
  const validatedVector = validateFeatureVectorInput(
    params.featureOutput,
    model.feature_schema_version,
  );

  const forestOut = predictRandomForest(model.trees, validatedVector);

  const record: MlPredictionRecord = {
    prediction_id: `pred_${crypto.randomUUID().slice(0, 12)}`,
    scan_id: params.scanId,
    model_id: model.model_id,
    model_version: model.model_version,
    algorithm: model.algorithm,
    feature_schema_version: model.feature_schema_version,
    predicted_class: forestOut.predicted_class,
    benign_probability: forestOut.benign_probability,
    malicious_probability: forestOut.malicious_probability,
    probability_calibration_note:
      'Class probabilities reflect uncalibrated soft-vote leaf proportions averaged across Random Forest trees and are not Platt-scaled or isotonic-calibrated posteriors.',
    feature_vector: validatedVector,
    feature_importance: model.feature_importance,
    predicted_at: new Date().toISOString(),
  };

  insertMlPrediction(record);

  return {
    prediction: record,
    model_summary: summary,
    tree_votes: forestOut.tree_votes,
  };
}
