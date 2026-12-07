import type { LabeledDatasetSample } from './dataset';
import { ML_FEATURE_DEFINITIONS } from './featureExtractor';
import type {
  DecisionTreeNode,
  FeatureImportanceEntry,
  MalwareClassLabel,
  RandomForestHyperparameters,
} from './types';

function createMulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

interface IndexedSample {
  features: number[];
  labelIndex: 0 | 1; // 0 = Benign, 1 = Malicious
  weight: number;
}

function giniFromWeights(w0: number, w1: number): number {
  const total = w0 + w1;
  if (total <= 0) return 0;
  const p0 = w0 / total;
  const p1 = w1 / total;
  return 1 - (p0 * p0 + p1 * p1);
}

function sampleFeaturesWithoutReplacement(
  totalFeatures: number,
  k: number,
  rand: () => number,
): number[] {
  const indices = Array.from({ length: totalFeatures }, (_, i) => i);
  const target = Math.max(1, Math.min(totalFeatures, k));
  for (let i = 0; i < target; i++) {
    const j = i + Math.floor(rand() * (totalFeatures - i));
    [indices[i], indices[j]] = [indices[j], indices[i]];
  }
  return indices.slice(0, target);
}

function buildDecisionTree(
  subset: IndexedSample[],
  depth: number,
  params: RandomForestHyperparameters,
  rand: () => number,
  impurityReductions: number[],
): DecisionTreeNode {
  let w0 = 0;
  let w1 = 0;
  let c0 = 0;
  let c1 = 0;

  for (const s of subset) {
    if (s.labelIndex === 0) {
      w0 += s.weight;
      c0 += 1;
    } else {
      w1 += s.weight;
      c1 += 1;
    }
  }

  const totalSamples = subset.length;
  const totalWeight = w0 + w1;
  const parentGini = giniFromWeights(w0, w1);

  if (
    depth >= params.maxDepth ||
    totalSamples < params.minSamplesSplit ||
    c0 === 0 ||
    c1 === 0
  ) {
    return {
      isLeaf: true,
      classWeights: [Number(w0.toFixed(6)), Number(w1.toFixed(6))],
      sampleCounts: [c0, c1],
    };
  }

  const featureCount = subset[0]?.features.length ?? ML_FEATURE_DEFINITIONS.length;
  const candidateFeatures = sampleFeaturesWithoutReplacement(
    featureCount,
    params.maxFeatures,
    rand,
  );

  let bestFeature = -1;
  let bestThreshold = 0;
  let bestGain = 0;

  for (const fIdx of candidateFeatures) {
    // Sort subset indices by feature fIdx value
    const sorted = subset
      .map((s) => ({ val: s.features[fIdx], labelIndex: s.labelIndex, weight: s.weight }))
      .sort((a, b) => a.val - b.val);

    let leftW0 = 0;
    let leftW1 = 0;
    let leftCount = 0;

    for (let i = 0; i < sorted.length - 1; i++) {
      const item = sorted[i];
      if (item.labelIndex === 0) {
        leftW0 += item.weight;
      } else {
        leftW1 += item.weight;
      }
      leftCount += 1;

      const nextVal = sorted[i + 1].val;
      if (item.val === nextVal) {
        continue;
      }

      const rightCount = totalSamples - leftCount;
      if (leftCount < params.minSamplesLeaf || rightCount < params.minSamplesLeaf) {
        continue;
      }

      const leftWeight = leftW0 + leftW1;
      const rightW0 = w0 - leftW0;
      const rightW1 = w1 - leftW1;
      const rightWeight = rightW0 + rightW1;

      const weightedImpurity =
        leftWeight * giniFromWeights(leftW0, leftW1) +
        rightWeight * giniFromWeights(rightW0, rightW1);
      const gain = totalWeight * parentGini - weightedImpurity;

      if (gain > bestGain + 1e-12) {
        bestGain = gain;
        bestFeature = fIdx;
        bestThreshold = Number(((item.val + nextVal) / 2).toFixed(6));
      }
    }
  }

  if (bestFeature === -1 || bestGain <= 1e-12) {
    return {
      isLeaf: true,
      classWeights: [Number(w0.toFixed(6)), Number(w1.toFixed(6))],
      sampleCounts: [c0, c1],
    };
  }

  impurityReductions[bestFeature] += bestGain;

  const leftSubset: IndexedSample[] = [];
  const rightSubset: IndexedSample[] = [];
  for (const s of subset) {
    if (s.features[bestFeature] <= bestThreshold) {
      leftSubset.push(s);
    } else {
      rightSubset.push(s);
    }
  }

  if (
    leftSubset.length < params.minSamplesLeaf ||
    rightSubset.length < params.minSamplesLeaf
  ) {
    return {
      isLeaf: true,
      classWeights: [Number(w0.toFixed(6)), Number(w1.toFixed(6))],
      sampleCounts: [c0, c1],
    };
  }

  return {
    isLeaf: false,
    featureIndex: bestFeature,
    threshold: bestThreshold,
    classWeights: [Number(w0.toFixed(6)), Number(w1.toFixed(6))],
    sampleCounts: [c0, c1],
    left: buildDecisionTree(leftSubset, depth + 1, params, rand, impurityReductions),
    right: buildDecisionTree(rightSubset, depth + 1, params, rand, impurityReductions),
  };
}

export interface TrainedForestOutput {
  trees: DecisionTreeNode[];
  feature_importance: FeatureImportanceEntry[];
  hyperparameters: RandomForestHyperparameters;
}

export function trainRandomForest(
  samples: LabeledDatasetSample[],
  hyperparameters: RandomForestHyperparameters,
): TrainedForestOutput {
  if (samples.length < 2) {
    throw new Error('Cannot train RandomForestClassifier with fewer than 2 samples.');
  }

  const nTotal = samples.length;
  const nBenign = samples.filter((s) => s.label === 'Benign').length;
  const nMalicious = nTotal - nBenign;

  if (nBenign === 0 || nMalicious === 0) {
    throw new Error(
      'Training split must contain both Benign and Malicious samples for supervised classification.',
    );
  }

  const benignWeight =
    hyperparameters.classWeight === 'balanced' ? nTotal / (2 * nBenign) : 1;
  const maliciousWeight =
    hyperparameters.classWeight === 'balanced' ? nTotal / (2 * nMalicious) : 1;

  const indexed: IndexedSample[] = samples.map((s) => ({
    features: s.features,
    labelIndex: s.label === 'Malicious' ? 1 : 0,
    weight: s.label === 'Malicious' ? maliciousWeight : benignWeight,
  }));

  const featureCount = ML_FEATURE_DEFINITIONS.length;
  const impurityReductions = new Array<number>(featureCount).fill(0);
  const trees: DecisionTreeNode[] = [];

  for (let t = 0; t < hyperparameters.nEstimators; t++) {
    const treeRand = createMulberry32(hyperparameters.randomSeed + t * 7919 + 17);
    const treeReductions = new Array<number>(featureCount).fill(0);

    let bootstrapSample: IndexedSample[];
    if (hyperparameters.bootstrap) {
      bootstrapSample = new Array<IndexedSample>(nTotal);
      for (let i = 0; i < nTotal; i++) {
        bootstrapSample[i] = indexed[Math.floor(treeRand() * nTotal)];
      }
    } else {
      bootstrapSample = indexed.slice();
    }

    const treeTotalWeight = bootstrapSample.reduce((sum, s) => sum + s.weight, 0);
    const root = buildDecisionTree(
      bootstrapSample,
      0,
      hyperparameters,
      treeRand,
      treeReductions,
    );
    trees.push(root);

    if (treeTotalWeight > 0) {
      for (let f = 0; f < featureCount; f++) {
        impurityReductions[f] += treeReductions[f] / treeTotalWeight;
      }
    }
  }

  const totalImpuritySum = impurityReductions.reduce((sum, v) => sum + v, 0);
  const featureImportance: FeatureImportanceEntry[] = ML_FEATURE_DEFINITIONS.map((def, idx) => ({
    index: idx,
    name: def.name,
    importance:
      totalImpuritySum > 0
        ? Number((impurityReductions[idx] / totalImpuritySum).toFixed(6))
        : 0,
  })).sort((a, b) => b.importance - a.importance || a.index - b.index);

  return {
    trees,
    feature_importance: featureImportance,
    hyperparameters,
  };
}

function predictSingleTree(node: DecisionTreeNode, featureVector: number[]): [number, number] {
  let current: DecisionTreeNode = node;
  while (!current.isLeaf) {
    const fIdx = current.featureIndex;
    const threshold = current.threshold;
    if (fIdx === undefined || threshold === undefined || !current.left || !current.right) {
      break;
    }
    const val = featureVector[fIdx];
    current = val <= threshold ? current.left : current.right;
  }

  const [w0, w1] = current.classWeights;
  const total = w0 + w1;
  if (total <= 0) {
    return [0.5, 0.5];
  }
  return [w0 / total, w1 / total];
}

export interface ForestPredictionOutput {
  predicted_class: MalwareClassLabel;
  benign_probability: number;
  malicious_probability: number;
  tree_votes: {
    benign_trees: number;
    malicious_trees: number;
    total_trees: number;
  };
}

export function predictRandomForest(
  trees: DecisionTreeNode[],
  featureVector: number[],
): ForestPredictionOutput {
  if (!Array.isArray(trees) || trees.length === 0) {
    throw new Error('Cannot run Random Forest inference without decision trees.');
  }

  let benignProbSum = 0;
  let maliciousProbSum = 0;
  let benignVotes = 0;
  let maliciousVotes = 0;

  for (const tree of trees) {
    const [p0, p1] = predictSingleTree(tree, featureVector);
    benignProbSum += p0;
    maliciousProbSum += p1;
    if (p1 >= p0) {
      maliciousVotes += 1;
    } else {
      benignVotes += 1;
    }
  }

  const n = trees.length;
  const maliciousProb = Number((maliciousProbSum / n).toFixed(4));
  const benignProb = Number((1 - maliciousProb).toFixed(4));

  return {
    predicted_class: maliciousProb >= 0.5 ? 'Malicious' : 'Benign',
    benign_probability: benignProb,
    malicious_probability: maliciousProb,
    tree_votes: {
      benign_trees: benignVotes,
      malicious_trees: maliciousVotes,
      total_trees: n,
    },
  };
}
