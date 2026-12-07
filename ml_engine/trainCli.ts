import { closeDatabase } from '../database/db';
import {
  saveModelArtifactAndRegister,
  trainAndEvaluateRandomForest,
} from './index';

function main() {
  const seedArg = process.argv[2] ? Number(process.argv[2]) : undefined;
  const run = trainAndEvaluateRandomForest({
    randomSeed: Number.isFinite(seedArg) ? seedArg : undefined,
  });

  const registered = saveModelArtifactAndRegister(run.model);

  console.log(
    JSON.stringify(
      {
        status: 'trained_and_registered',
        model_id: registered.model_id,
        model_version: registered.model_version,
        algorithm: registered.algorithm,
        artifact_path: registered.artifact_path,
        feature_schema_version: registered.feature_schema_version,
        training_dataset: registered.training_dataset,
        training_sample_count: registered.training_sample_count,
        class_distribution: registered.class_distribution,
        hyperparameters: registered.hyperparameters,
        candidate_results: run.candidate_results,
        evaluation_metrics: registered.evaluation_metrics,
        top_feature_importance: registered.feature_importance.slice(0, 12),
        limitations: registered.limitations,
      },
      null,
      2,
    ),
  );

  closeDatabase();
}

main();
