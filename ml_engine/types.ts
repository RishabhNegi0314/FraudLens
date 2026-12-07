export type MalwareClassLabel = 'Benign' | 'Malicious';

export interface RandomForestHyperparameters {
  nEstimators: number;
  maxDepth: number;
  minSamplesSplit: number;
  minSamplesLeaf: number;
  maxFeatures: number;
  bootstrap: boolean;
  classWeight: 'balanced' | 'none';
  randomSeed: number;
}

export interface DecisionTreeNode {
  isLeaf: boolean;
  featureIndex?: number;
  threshold?: number;
  left?: DecisionTreeNode;
  right?: DecisionTreeNode;
  /** Weighted class counts at this leaf [benignWeight, maliciousWeight] */
  classWeights: [number, number];
  /** Unweighted raw sample counts at this leaf [benignCount, maliciousCount] */
  sampleCounts: [number, number];
}

export interface FeatureImportanceEntry {
  index: number;
  name: string;
  importance: number;
}

export interface ConfusionMatrixResult {
  labels: ['Benign', 'Malicious'];
  true_negative: number;
  false_positive: number;
  false_negative: number;
  true_positive: number;
}

export interface PerClassMetrics {
  precision: number;
  recall: number;
  f1_score: number;
  support: number;
}

export interface ModelEvaluationMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  roc_auc: number | null;
  false_positive_rate: number;
  false_negative_rate: number;
  confusion_matrix: ConfusionMatrixResult;
  per_class: Record<MalwareClassLabel, PerClassMetrics>;
  test_sample_count: number;
  validation_sample_count: number;
  accuracy_limitation_note: string;
}

export interface DatasetProvenanceSummary {
  dataset_id: string;
  dataset_name: string;
  dataset_type: 'experimental_synthetic_benchmark' | 'external_adapted_dataset';
  is_synthetic_experimental: boolean;
  license: string;
  source_notes: string;
  total_raw_records: number;
  duplicates_removed: number;
  unique_records_used: number;
  train_sample_count: number;
  validation_sample_count: number;
  test_sample_count: number;
  class_distribution: Record<MalwareClassLabel, number>;
  family_group_count: number;
  leakage_prevention: string;
  unmapped_external_features: string[];
}

export interface PersistedRandomForestModel {
  model_id: string;
  model_version: string;
  algorithm: 'RandomForestClassifier';
  implementation: string;
  feature_schema_version: string;
  feature_names: string[];
  classes: ['Benign', 'Malicious'];
  training_dataset: DatasetProvenanceSummary;
  training_sample_count: number;
  class_distribution: Record<MalwareClassLabel, number>;
  hyperparameters: RandomForestHyperparameters;
  evaluation_metrics: ModelEvaluationMetrics;
  feature_importance: FeatureImportanceEntry[];
  trained_at: string;
  random_seed: number;
  limitations: string[];
  trees: DecisionTreeNode[];
}

export interface ModelRegistrySummary {
  available: true;
  model_id: string;
  model_version: string;
  algorithm: 'RandomForestClassifier';
  feature_schema_version: string;
  artifact_path: string;
  training_dataset: DatasetProvenanceSummary;
  training_sample_count: number;
  class_distribution: Record<MalwareClassLabel, number>;
  hyperparameters: RandomForestHyperparameters;
  evaluation_metrics: ModelEvaluationMetrics;
  feature_importance: FeatureImportanceEntry[];
  trained_at: string;
  random_seed: number;
  limitations: string[];
}

export interface MlPredictionRecord {
  prediction_id: string;
  scan_id: string;
  model_id: string;
  model_version: string;
  algorithm: 'RandomForestClassifier';
  feature_schema_version: string;
  predicted_class: MalwareClassLabel;
  benign_probability: number;
  malicious_probability: number;
  probability_calibration_note: string;
  feature_vector: number[];
  feature_importance: FeatureImportanceEntry[];
  predicted_at: string;
}
