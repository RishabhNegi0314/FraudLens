import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import {
  createUnavailableDynamicAnalysis,
  extractApkFromBuffer,
  importDynamicReport,
  runStaticAnalysis,
} from '../apk_analyzer/index';
import { createBackendApp } from '../backend/app';
import { normalizeEvidence } from '../backend/evidenceNormalizer';
import {
  closeDatabase,
  getActiveMlModelSummary,
  getLatestMlPredictionByScanId,
  getScanById,
} from '../database/db';
import {
  adaptExternalDatasetRecords,
  bootstrapActiveModelOnStartup,
  buildExperimentalBenchmarkDataset,
  evaluateModelOnSplit,
  extractMlFeatureVector,
  IncompatibleFeatureSchemaError,
  loadActiveModel,
  ML_FEATURE_DEFINITIONS,
  ML_FEATURE_SCHEMA_VERSION,
  ModelUnavailableError,
  predictRandomForest,
  prepareDatasetSplits,
  runMlInferenceForScan,
  saveModelArtifactAndRegister,
  trainAndEvaluateRandomForest,
  trainRandomForest,
  validateFeatureVectorInput,
} from '../ml_engine/index';
import {
  buildBinaryAxmlManifest,
  buildDexBuffer,
  buildSampleValidApk,
  buildZipBuffer,
} from './fixtures/apkBuilder';

test('Stage 5: Feature schema validator enforces v4.0 length, order, types, and rejects incompatible schemas', () => {
  const apk = buildSampleValidApk({ includeCert: true, multiDex: true });
  const extraction = extractApkFromBuffer(apk, { fileName: 'schema_val.apk' });
  const staticAnalysis = runStaticAnalysis(extraction);
  const bundle = normalizeEvidence({
    extraction,
    staticAnalysis,
    dynamicAnalysis: createUnavailableDynamicAnalysis(),
  });
  const vec = extractMlFeatureVector(bundle, extraction);

  const validated = validateFeatureVectorInput(vec, ML_FEATURE_SCHEMA_VERSION);
  assert.equal(validated.length, 24);

  // Wrong schema version
  assert.throws(
    () =>
      validateFeatureVectorInput(
        { ...vec, feature_schema_version: '3.0' },
        ML_FEATURE_SCHEMA_VERSION,
      ),
    (err) => err instanceof IncompatibleFeatureSchemaError && err.statusCode === 422,
  );

  // Wrong feature length
  assert.throws(
    () =>
      validateFeatureVectorInput(
        { ...vec, features: vec.features.slice(0, 23) },
        ML_FEATURE_SCHEMA_VERSION,
      ),
    (err) => err instanceof IncompatibleFeatureSchemaError,
  );

  // Swapped feature order
  const swappedNames = [...vec.feature_names];
  [swappedNames[0], swappedNames[1]] = [swappedNames[1], swappedNames[0]];
  assert.throws(
    () =>
      validateFeatureVectorInput(
        { ...vec, feature_names: swappedNames },
        ML_FEATURE_SCHEMA_VERSION,
      ),
    (err) => err instanceof IncompatibleFeatureSchemaError,
  );

  // Invalid binary value
  const badBinary = [...vec.features];
  badBinary[16] = 2;
  assert.throws(
    () =>
      validateFeatureVectorInput(
        { ...vec, features: badBinary },
        ML_FEATURE_SCHEMA_VERSION,
      ),
    (err) => err instanceof IncompatibleFeatureSchemaError,
  );
});

test('Stage 5: Dataset deduplication, external adapter, and family-isolated stratified splits prevent leakage', () => {
  const raw = buildExperimentalBenchmarkDataset(20261206);
  const splits = prepareDatasetSplits(raw, { randomSeed: 20261206 });

  assert.equal(splits.provenance.is_synthetic_experimental, true);
  assert.equal(splits.provenance.duplicates_removed, 6);
  assert.equal(
    splits.train.length + splits.validation.length + splits.test.length,
    splits.provenance.unique_records_used,
  );

  // Zero family_group overlap across splits
  const trainFamilies = new Set(splits.train.map((s) => s.family_group));
  const valFamilies = new Set(splits.validation.map((s) => s.family_group));
  const testFamilies = new Set(splits.test.map((s) => s.family_group));

  for (const fam of trainFamilies) {
    assert.equal(valFamilies.has(fam), false, `Family "${fam}" leaked between train and val`);
    assert.equal(testFamilies.has(fam), false, `Family "${fam}" leaked between train and test`);
  }
  for (const fam of valFamilies) {
    assert.equal(testFamilies.has(fam), false, `Family "${fam}" leaked between val and test`);
  }

  // External adapter maps valid records and rejects unlabeled records explicitly
  const adapted = adaptExternalDatasetRecords(
    [
      {
        sample_id: 'drebin-1',
        family_group: 'drebin_fakeinst',
        label: 'Malicious',
        has_sms: 1,
        has_dex_class_loader: 1,
        has_ip_url: 1,
        target_sdk: 22,
      },
      {
        sample_id: 'drebin-unlabeled',
        family_group: 'unknown',
        has_sms: 1,
      },
    ],
    'drebin_v1',
  );
  assert.equal(adapted.samples.length, 1);
  assert.equal(adapted.rejected_rows.length, 1);
  assert.equal(adapted.unmapped_features.length > 0, true);
});

test('Stage 5: Random Forest training is deterministic/reproducible and evaluation metrics match confusion matrix', () => {
  const runA = trainAndEvaluateRandomForest({ randomSeed: 12345 });
  const runB = trainAndEvaluateRandomForest({ randomSeed: 12345 });

  assert.equal(runA.model.algorithm, 'RandomForestClassifier');
  assert.equal(runA.model.trees.length, runB.model.trees.length);
  assert.deepEqual(runA.model.feature_importance, runB.model.feature_importance);
  assert.deepEqual(runA.model.evaluation_metrics, runB.model.evaluation_metrics);

  // Sum of normalized MDI feature importances equals ~1.0
  const impSum = runA.model.feature_importance.reduce((s, e) => s + e.importance, 0);
  assert.ok(Math.abs(impSum - 1.0) < 0.01, `Expected feature importance sum ~1.0, got ${impSum}`);

  // Direct verification of confusion matrix arithmetic & class probability sum
  const cm = runA.model.evaluation_metrics.confusion_matrix;
  const totalTest = cm.true_negative + cm.false_positive + cm.false_negative + cm.true_positive;
  assert.equal(totalTest, runA.model.evaluation_metrics.test_sample_count);

  const expectedAcc = Number(((cm.true_positive + cm.true_negative) / totalTest).toFixed(4));
  assert.equal(runA.model.evaluation_metrics.accuracy, expectedAcc);

  // Verify single prediction sums probabilities to 1.0
  const splits = prepareDatasetSplits(buildExperimentalBenchmarkDataset(12345), {
    randomSeed: 12345,
  });
  for (const sample of splits.test.slice(0, 5)) {
    const pred = predictRandomForest(runA.model.trees, sample.features);
    assert.ok(Math.abs(pred.benign_probability + pred.malicious_probability - 1) <= 0.0002);
    assert.equal(
      pred.predicted_class,
      pred.malicious_probability >= 0.5 ? 'Malicious' : 'Benign',
    );
  }

  // Also test trainRandomForest + evaluateModelOnSplit directly on a clean split
  const manualForest = trainRandomForest(splits.train, {
    nEstimators: 25,
    maxDepth: 5,
    minSamplesSplit: 2,
    minSamplesLeaf: 1,
    maxFeatures: 5,
    bootstrap: true,
    classWeight: 'balanced',
    randomSeed: 99,
  });
  const evalManual = evaluateModelOnSplit(manualForest.trees, splits.test, splits.validation.length);
  assert.equal(evalManual.test_sample_count, splits.test.length);
  assert.ok(evalManual.roc_auc !== null && evalManual.roc_auc >= 0 && evalManual.roc_auc <= 1);
});

test('Stage 5: Model registry persists across restarts and fails explicitly (never Benign) when missing or incompatible', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fraudlens-stage5-reg-'));
  const dbPath = path.join(tmpDir, 'stage5_reg.db');
  const modelsDir = path.join(tmpDir, 'models');
  process.env.FRAUDLENS_DB_PATH = dbPath;
  process.env.FRAUDLENS_MODELS_DIR = modelsDir;

  try {
    // Missing model throws ModelUnavailableError (HTTP 503) — never falls back to Benign
    assert.throws(
      () => loadActiveModel({ modelsDir }),
      (err) => err instanceof ModelUnavailableError && err.statusCode === 503,
    );

    const run = trainAndEvaluateRandomForest({ randomSeed: 20261206 });
    const summary = saveModelArtifactAndRegister(run.model, { modelsDir });
    assert.equal(summary.available, true);
    assert.equal(fs.existsSync(summary.artifact_path), true);

    // Simulate process/DB restart
    closeDatabase();
    const reloadedSummary = getActiveMlModelSummary();
    assert.ok(reloadedSummary);
    assert.equal(reloadedSummary.model_id, run.model.model_id);
    const loaded = loadActiveModel({ modelsDir });
    assert.equal(loaded.model.trees.length, run.model.trees.length);

    // Delete artifact from disk -> explicit ModelUnavailableError
    fs.unlinkSync(summary.artifact_path);
    assert.throws(
      () => loadActiveModel({ modelsDir }),
      (err) => err instanceof ModelUnavailableError && err.code === 'MODEL_ARTIFACT_MISSING',
    );
  } finally {
    closeDatabase();
    delete process.env.FRAUDLENS_DB_PATH;
    delete process.env.FRAUDLENS_MODELS_DIR;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Stage 5: End-to-end API trains/serves model, runs prediction on benign & malicious APKs, persists to SQLite, and handles errors', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fraudlens-stage5-api-'));
  const dbPath = path.join(tmpDir, 'stage5_api.db');
  const modelsDir = path.join(tmpDir, 'models');
  process.env.FRAUDLENS_DB_PATH = dbPath;
  process.env.FRAUDLENS_MODELS_DIR = modelsDir;

  const app = createBackendApp();
  const server = app.listen(0, '127.0.0.1');

  try {
    await new Promise<void>((resolve) => server.once('listening', () => resolve()));
    const { port } = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${port}`;

    // Build a minimal benign offline APK fixture
    const benignManifest = buildBinaryAxmlManifest({
      name: 'manifest',
      attrs: [
        { name: 'package', type: 'string', value: 'com.test.benigncalc' },
        { name: 'versionName', resourceId: 0x0101021c, type: 'string', value: '1.0.0' },
        { name: 'versionCode', resourceId: 0x0101021b, type: 'int', value: 1 },
      ],
      children: [
        {
          name: 'uses-sdk',
          attrs: [
            { name: 'minSdkVersion', resourceId: 0x0101020c, type: 'int', value: 24 },
            { name: 'targetSdkVersion', resourceId: 0x01010270, type: 'int', value: 34 },
          ],
        },
        {
          name: 'uses-permission',
          attrs: [
            { name: 'name', resourceId: 0x01010003, type: 'string', value: 'android.permission.VIBRATE' },
          ],
        },
        { name: 'application' },
      ],
    });
    const benignApk = buildZipBuffer([
      { name: 'AndroidManifest.xml', data: benignManifest },
      { name: 'classes.dex', data: buildDexBuffer(['Landroid/widget/TextView;']) },
    ]);

    // Upload benign APK
    const uploadForm = new FormData();
    uploadForm.append(
      'apk',
      new Blob([new Uint8Array(benignApk)], { type: 'application/vnd.android.package-archive' }),
      'benign_calc.apk',
    );
    const upRes = await fetch(`${baseUrl}/api/scans/upload`, { method: 'POST', body: uploadForm });
    assert.equal(upRes.status, 201);
    const upBody = (await upRes.json()) as { scan_id: string };

    // Before static analysis -> 409
    const preAnalyzePred = await fetch(`${baseUrl}/api/scans/${upBody.scan_id}/predict`, {
      method: 'POST',
    });
    assert.equal(preAnalyzePred.status, 409);

    // Run static analysis
    const analyzeRes = await fetch(`${baseUrl}/api/scans/${upBody.scan_id}/analyze`, {
      method: 'POST',
    });
    assert.equal(analyzeRes.status, 200);

    // Before registering model -> 503 (never Benign fallback)
    const noModelRes = await fetch(`${baseUrl}/api/scans/${upBody.scan_id}/predict`, {
      method: 'POST',
    });
    assert.equal(noModelRes.status, 503);

    const modelMissingStatus = await fetch(`${baseUrl}/api/ml/model`);
    assert.equal(modelMissingStatus.status, 200);
    const modelMissingJson = (await modelMissingStatus.json()) as { available: boolean };
    assert.equal(modelMissingJson.available, false);

    // Train and register model
    const trained = trainAndEvaluateRandomForest({ randomSeed: 20261206 });
    saveModelArtifactAndRegister(trained.model, { modelsDir });

    const modelReadyRes = await fetch(`${baseUrl}/api/ml/model`);
    assert.equal(modelReadyRes.status, 200);
    const modelReadyJson = (await modelReadyRes.json()) as {
      available: boolean;
      algorithm: string;
      evaluation_metrics: { confusion_matrix: unknown };
    };
    assert.equal(modelReadyJson.available, true);
    assert.equal(modelReadyJson.algorithm, 'RandomForestClassifier');

    // Run prediction on benign APK
    const predBenignRes = await fetch(`${baseUrl}/api/scans/${upBody.scan_id}/predict`, {
      method: 'POST',
    });
    assert.equal(predBenignRes.status, 200);
    const predBenignBody = (await predBenignRes.json()) as {
      prediction: {
        predicted_class: string;
        benign_probability: number;
        malicious_probability: number;
        feature_vector: number[];
      };
    };
    assert.equal(predBenignBody.prediction.predicted_class, 'Benign');
    assert.equal(predBenignBody.prediction.feature_vector.length, ML_FEATURE_DEFINITIONS.length);

    // Upload & classify suspicious APK with SMS + DCL + IP literal + dynamic report
    const susApk = buildSampleValidApk({ includeCert: true, multiDex: true });
    const susForm = new FormData();
    susForm.append(
      'apk',
      new Blob([new Uint8Array(susApk)], { type: 'application/vnd.android.package-archive' }),
      'sus_spy.apk',
    );
    const susUpRes = await fetch(`${baseUrl}/api/scans/upload`, { method: 'POST', body: susForm });
    assert.equal(susUpRes.status, 201);
    const susUpBody = (await susUpRes.json()) as { scan_id: string };

    await fetch(`${baseUrl}/api/scans/${susUpBody.scan_id}/dynamic-report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        source_tool: 'mobsf_dynamic',
        sms_call_activity: [{ action: 'SmsManager.sendTextMessage', severity: 'high' }],
        network_requests: [{ url: 'http://198.51.100.42:8080/gate.bin' }],
      }),
    });

    const predSusRes = await fetch(`${baseUrl}/api/scans/${susUpBody.scan_id}/predict`, {
      method: 'POST',
    });
    assert.equal(predSusRes.status, 200);
    const predSusBody = (await predSusRes.json()) as {
      prediction: { predicted_class: string; malicious_probability: number };
    };
    assert.equal(predSusBody.prediction.predicted_class, 'Malicious');

    // Verify GET /prediction and persistence after restart
    const getPredRes = await fetch(`${baseUrl}/api/scans/${susUpBody.scan_id}/prediction`);
    assert.equal(getPredRes.status, 200);
    const getPredBody = (await getPredRes.json()) as {
      predicted: boolean;
      prediction: { predicted_class: string };
    };
    assert.equal(getPredBody.predicted, true);
    assert.equal(getPredBody.prediction.predicted_class, 'Malicious');

    closeDatabase();
    const persistedPred = getLatestMlPredictionByScanId(susUpBody.scan_id);
    const persistedScan = getScanById(susUpBody.scan_id);
    assert.ok(persistedPred);
    assert.equal(persistedPred.predicted_class, 'Malicious');
    assert.equal(persistedScan?.ml_prediction, 'Malicious');

    // Verify direct incompatible schema refusal via runMlInferenceForScan
    const benignExt = extractApkFromBuffer(benignApk, { fileName: 'b.apk' });
    const bogusVec = {
      ...extractMlFeatureVector(
        normalizeEvidence({
          extraction: benignExt,
          staticAnalysis: runStaticAnalysis(benignExt),
          dynamicAnalysis: createUnavailableDynamicAnalysis(),
        }),
      ),
      feature_schema_version: '9.9',
    };
    assert.throws(
      () =>
        runMlInferenceForScan({
          scanId: upBody.scan_id,
          featureOutput: bogusVec as unknown as ReturnType<typeof extractMlFeatureVector>,
          modelsDir,
        }),
      (err) => err instanceof IncompatibleFeatureSchemaError && err.statusCode === 422,
    );
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    closeDatabase();
    delete process.env.FRAUDLENS_DB_PATH;
    delete process.env.FRAUDLENS_MODELS_DIR;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Stage 5: Startup bootstrapper registers existing valid artifact into empty SQLite DB and trains if none exist', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fraudlens-stage5-boot-'));
  const dbPath = path.join(tmpDir, 'stage5_boot.db');
  const modelsDir = path.join(tmpDir, 'models');
  process.env.FRAUDLENS_DB_PATH = dbPath;
  process.env.FRAUDLENS_MODELS_DIR = modelsDir;

  try {
    // 1. Fresh DB + empty modelsDir -> trains genuinely and persists
    const firstBoot = bootstrapActiveModelOnStartup({ modelsDir, randomSeed: 20261206 });
    assert.equal(firstBoot.action, 'trained_and_registered');
    assert.equal(firstBoot.summary.available, true);
    assert.equal(fs.existsSync(firstBoot.summary.artifact_path), true);

    // 2. Subsequent boot with populated DB -> verifies existing
    const secondBoot = bootstrapActiveModelOnStartup({ modelsDir });
    assert.equal(secondBoot.action, 'verified_existing');
    assert.equal(secondBoot.summary.model_id, firstBoot.summary.model_id);

    // 3. Simulate DB reset/fresh SQLite file while artifact remains in modelsDir
    closeDatabase();
    fs.unlinkSync(dbPath);
    const thirdBoot = bootstrapActiveModelOnStartup({ modelsDir });
    assert.equal(thirdBoot.action, 'registered_existing_artifact');
    assert.equal(thirdBoot.summary.model_id, firstBoot.summary.model_id);

    // Verify SQLite main DB file itself is checkpointed (not stranded at 4096 empty page)
    const dbStats = fs.statSync(dbPath);
    assert.equal(dbStats.size > 4096, true);
  } finally {
    closeDatabase();
    delete process.env.FRAUDLENS_DB_PATH;
    delete process.env.FRAUDLENS_MODELS_DIR;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
