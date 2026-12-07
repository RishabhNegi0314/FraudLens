import type { ModuleReadiness } from '../apk_analyzer/index';
import { getActiveModelRegistryStatus } from './modelRegistry';

export * from './types';
export * from './featureExtractor';
export * from './featureValidator';
export * from './dataset';
export * from './randomForest';
export * from './evaluator';
export * from './trainer';
export * from './modelRegistry';

export function getMlEngineStatus(): ModuleReadiness {
  let summary =
    'Supervised RandomForestClassifier engine ready (Stage 5); awaiting persisted trained model artifact.';
  try {
    const status = getActiveModelRegistryStatus();
    if (status.available) {
      summary = `Supervised RandomForestClassifier (${status.model_version}) active on 24-feature v${status.feature_schema_version} vectors (Test F1=${(
        status.evaluation_metrics.f1_score * 100
      ).toFixed(1)}%).`;
    }
  } catch {
    // Keep status check safe during uninitialized DB state
  }

  return {
    module: 'ml_engine',
    stage: 'Stage 5',
    ready: true,
    mode: 'active',
    summary,
  };
}
