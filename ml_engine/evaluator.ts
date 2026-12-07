import type { LabeledDatasetSample } from './dataset';
import { predictRandomForest } from './randomForest';
import type {
  ConfusionMatrixResult,
  DecisionTreeNode,
  ModelEvaluationMetrics,
  PerClassMetrics,
} from './types';

function roundMetric(val: number): number {
  return Number(val.toFixed(4));
}

function safeDivide(numerator: number, denominator: number): number {
  return denominator > 0 ? numerator / denominator : 0;
}

/**
 * Computes exact trapezoidal ROC-AUC over all predicted malicious probability thresholds.
 * Returns null if the evaluation split contains only one class.
 */
export function computeRocAuc(
  scores: Array<{ label: 0 | 1; prob: number }>,
): number | null {
  const totalPos = scores.filter((s) => s.label === 1).length;
  const totalNeg = scores.length - totalPos;
  if (totalPos === 0 || totalNeg === 0) {
    return null;
  }

  const sorted = scores.slice().sort((a, b) => b.prob - a.prob);
  const points: Array<{ fpr: number; tpr: number }> = [{ fpr: 0, tpr: 0 }];

  let tp = 0;
  let fp = 0;
  let i = 0;

  while (i < sorted.length) {
    const threshold = sorted[i].prob;
    while (i < sorted.length && sorted[i].prob === threshold) {
      if (sorted[i].label === 1) tp += 1;
      else fp += 1;
      i += 1;
    }
    points.push({
      fpr: fp / totalNeg,
      tpr: tp / totalPos,
    });
  }

  let auc = 0;
  for (let k = 1; k < points.length; k++) {
    const width = points[k].fpr - points[k - 1].fpr;
    const avgHeight = (points[k].tpr + points[k - 1].tpr) / 2;
    auc += width * avgHeight;
  }

  return roundMetric(auc);
}

export function evaluateModelOnSplit(
  trees: DecisionTreeNode[],
  samples: LabeledDatasetSample[],
  validationSampleCount = 0,
): ModelEvaluationMetrics {
  if (samples.length === 0) {
    throw new Error('Cannot evaluate model on an empty split.');
  }

  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;
  const rocInputs: Array<{ label: 0 | 1; prob: number }> = [];

  for (const s of samples) {
    const pred = predictRandomForest(trees, s.features);
    const actualPos = s.label === 'Malicious';
    const predPos = pred.predicted_class === 'Malicious';

    rocInputs.push({
      label: actualPos ? 1 : 0,
      prob: pred.malicious_probability,
    });

    if (actualPos && predPos) tp += 1;
    else if (!actualPos && !predPos) tn += 1;
    else if (!actualPos && predPos) fp += 1;
    else fn += 1;
  }

  const total = samples.length;
  const accuracy = roundMetric(safeDivide(tp + tn, total));
  const precision = roundMetric(safeDivide(tp, tp + fp));
  const recall = roundMetric(safeDivide(tp, tp + fn));
  const f1 = roundMetric(safeDivide(2 * precision * recall, precision + recall));
  const fpr = roundMetric(safeDivide(fp, fp + tn));
  const fnr = roundMetric(safeDivide(fn, fn + tp));
  const rocAuc = computeRocAuc(rocInputs);

  const benignPrec = roundMetric(safeDivide(tn, tn + fn));
  const benignRec = roundMetric(safeDivide(tn, tn + fp));
  const benignF1 = roundMetric(
    safeDivide(2 * benignPrec * benignRec, benignPrec + benignRec),
  );

  const confusionMatrix: ConfusionMatrixResult = {
    labels: ['Benign', 'Malicious'],
    true_negative: tn,
    false_positive: fp,
    false_negative: fn,
    true_positive: tp,
  };

  const perClass: Record<'Benign' | 'Malicious', PerClassMetrics> = {
    Benign: {
      precision: benignPrec,
      recall: benignRec,
      f1_score: benignF1,
      support: tn + fp,
    },
    Malicious: {
      precision,
      recall,
      f1_score: f1,
      support: tp + fn,
    },
  };

  return {
    accuracy,
    precision,
    recall,
    f1_score: f1,
    roc_auc: rocAuc,
    false_positive_rate: fpr,
    false_negative_rate: fnr,
    confusion_matrix: confusionMatrix,
    per_class: perClass,
    test_sample_count: total,
    validation_sample_count: validationSampleCount,
    accuracy_limitation_note:
      'Accuracy alone is insufficient in Android malware detection due to real-world class imbalance (benign apps vastly outnumber malware in app stores, creating the base-rate paradox) and asymmetric error costs: a false negative allows malicious software onto a device, whereas a false positive causes analyst triage friction. Precision, Recall, F1, FPR, FNR, and ROC-AUC must be evaluated together.',
  };
}
