import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import {
  EVIDENCE_SCHEMA_VERSION,
  type AnalysisFinding,
  type ExternalThreatIntelFinding,
  type NormalizedEvidenceBundle,
} from '../apk_analyzer/analysisTypes';
import {
  extractApkFromBuffer,
  importDynamicReport,
  runStaticAnalysis,
} from '../apk_analyzer/index';
import { createBackendApp } from '../backend/app';
import { normalizeEvidence } from '../backend/evidenceNormalizer';
import {
  closeDatabase,
  getDatabase,
  getNormalizedEvidenceByScanId,
  insertApkExtraction,
  upsertScanAnalysis,
} from '../database/db';
import {
  extractMlFeatureVector,
  ML_FEATURE_DEFINITIONS,
} from '../ml_engine/index';
import { buildRagThreatQueries } from '../rag_engine/index';
import { buildSampleValidApk } from './fixtures/apkBuilder';

test('Stage 4: Normalizes evidence across all 4 sources with version 4.0 schema and epistemic separation', () => {
  const apk = buildSampleValidApk({ includeCert: true, multiDex: true });
  const extraction = extractApkFromBuffer(apk, { fileName: 'stage4_all_sources.apk' });
  const staticAnalysis = runStaticAnalysis(extraction);
  const dynamicAnalysis = importDynamicReport({
    source_tool: 'mobsf_dynamic',
    captured_at: '2026-12-06T09:00:00Z',
    network_requests: [
      {
        url: 'http://198.51.100.42:8080/payload.bin',
        timestamp: '2026-12-06T09:00:05Z',
      },
    ],
  });

  const threatIntel: ExternalThreatIntelFinding[] = [
    {
      intel_id: 'ti-ip-198-51-100-42',
      category: 'threat_intel_ioc',
      indicator: '198.51.100.42',
      title: 'External Threat Feed Hit on 198.51.100.42',
      description: 'Test feed indicator matching IPv4 endpoint observed in DEX and runtime logs.',
      severity: 'high',
      confidence: 0.87,
      source_name: 'verified_ioc_feed',
      source_file: 'classes2.dex',
      evidence: ['198.51.100.42'],
      timestamp: '2026-12-06T08:00:00Z',
    },
  ];

  const bundle = normalizeEvidence({
    extraction,
    staticAnalysis,
    dynamicAnalysis,
    threatIntelFindings: threatIntel,
    normalizedAt: '2026-12-06T09:30:00.000Z',
  });

  assert.equal(bundle.schema_version, EVIDENCE_SCHEMA_VERSION);
  assert.equal(bundle.counts_by_source_layer.apk_extraction > 0, true);
  assert.equal(bundle.counts_by_source_layer.static_analysis > 0, true);
  assert.equal(bundle.counts_by_source_layer.dynamic_analysis, 1);
  assert.equal(bundle.counts_by_source_layer.external_threat_intelligence, 1);

  assert.equal(bundle.counts_by_epistemic_status.static_indicator > 0, true);
  assert.equal(bundle.counts_by_epistemic_status.heuristic_suspicion > 0, true);
  assert.equal(bundle.counts_by_epistemic_status.observed_behaviour, 1);
  assert.equal(bundle.counts_by_epistemic_status.external_threat_intelligence, 1);

  for (const item of bundle.evidence) {
    assert.equal(item.schema_version, '4.0');
    assert.ok(item.evidence_id);
    assert.equal(item.scan_id, extraction.scan_id);
    assert.ok(item.source_type);
    assert.ok(item.detection_method);
    assert.ok(item.epistemic_status);
    assert.ok(item.confidence_basis);
    assert.ok(item.severity_basis);
    assert.equal(Array.isArray(item.raw_evidence_reference), true);
    assert.equal(item.raw_evidence_reference.length >= 1, true);
    assert.equal(Array.isArray(item.related_evidence_ids), true);
  }
});

test('Stage 4: Deduplication prevents incorrect merging across DEX files, source types, timestamps, and distinct evidence', () => {
  const apk = buildSampleValidApk({ includeCert: true, multiDex: false });
  const extraction = extractApkFromBuffer(apk, { fileName: 'dedup_rules.apk' });
  const staticAnalysis = runStaticAnalysis(extraction);

  // Two findings with same category/title from DIFFERENT DEX files must NOT merge
  const refDex1: AnalysisFinding = {
    finding_id: 'dup-check-dex1',
    category: 'sensitive_api_reflection',
    title: 'Reflection Symbol Reference',
    description: 'Reflection call in classes.dex',
    severity: 'low',
    confidence: 0.8,
    evidence: ['Ljava/lang/reflect/Method;->invoke'],
    evidence_sources: ['classes.dex'],
    detection_method: 'static_dex_reference',
    epistemic_status: 'static_indicator',
    limitations: 'Static string presence only.',
  };
  const refDex2: AnalysisFinding = {
    ...refDex1,
    finding_id: 'dup-check-dex2',
    description: 'Reflection call in classes2.dex',
    evidence_sources: ['classes2.dex'],
  };
  // Different underlying evidence in same DEX file must NOT merge
  const refDex1OtherEvidence: AnalysisFinding = {
    ...refDex1,
    finding_id: 'dup-check-dex1-other',
    evidence: ['Ljava/lang/Class;->forName'],
  };
  // Exact duplicate in classes.dex with identical evidence MUST merge and preserve both raw refs
  const refDex1ExactDup: AnalysisFinding = {
    ...refDex1,
    finding_id: 'dup-check-dex1-exact-copy',
  };

  staticAnalysis.findings.push(refDex1, refDex2, refDex1OtherEvidence, refDex1ExactDup);

  // Two dynamic events with DIFFERENT timestamps must NOT merge; identical timestamp DOES merge
  const dynamicAnalysis = importDynamicReport({
    source_tool: 'sandbox_runner',
    network_requests: [
      { url: 'https://api.example-telemetry.org/collect', timestamp: '2026-12-06T09:00:00Z' },
      { url: 'https://api.example-telemetry.org/collect', timestamp: '2026-12-06T09:00:05Z' },
      { url: 'https://api.example-telemetry.org/collect', timestamp: '2026-12-06T09:00:00Z' },
    ],
  });

  const bundle = normalizeEvidence({
    extraction,
    staticAnalysis,
    dynamicAnalysis,
  });

  const dex1Merged = bundle.evidence.find(
    (e) =>
      e.source_file === 'classes.dex' &&
      e.supporting_evidence.includes('Ljava/lang/reflect/Method;->invoke'),
  );
  const dex2Separate = bundle.evidence.find(
    (e) =>
      e.source_file === 'classes2.dex' &&
      e.supporting_evidence.includes('Ljava/lang/reflect/Method;->invoke'),
  );
  const dex1Other = bundle.evidence.find(
    (e) =>
      e.source_file === 'classes.dex' &&
      e.supporting_evidence.includes('Ljava/lang/Class;->forName'),
  );

  assert.ok(dex1Merged);
  assert.ok(dex2Separate);
  assert.ok(dex1Other);
  assert.equal(dex1Merged.deduplicated_count, 2);
  assert.equal(dex1Merged.raw_evidence_reference.length, 2);
  assert.notEqual(dex1Merged.evidence_id, dex2Separate.evidence_id);

  // Dynamic events: 09:00:00Z merged (2 -> 1), 09:00:05Z separate (1) => 2 dynamic normalized records
  assert.equal(bundle.counts_by_source_layer.dynamic_analysis, 2);
  const dynMerged = bundle.evidence.find(
    (e) => e.source_type === 'dynamic_analysis' && e.timestamp === '2026-12-06T09:00:00.000Z',
  );
  assert.equal(dynMerged?.deduplicated_count, 2);
});

test('Stage 4: Correlation linking connects READ_SMS + SMS API + Network while preserving individual records, and decouples confidence from severity', () => {
  const apk = buildSampleValidApk({ includeCert: true, multiDex: true });
  const extraction = extractApkFromBuffer(apk, { fileName: 'corr_links.apk' });
  const staticAnalysis = runStaticAnalysis(extraction);
  const dynamicAnalysis = importDynamicReport({
    source_tool: 'mobsf_dynamic',
    sms_call_activity: [
      { action: 'SmsManager.sendTextMessage', severity: 'high', timestamp: '2026-12-06T09:05:00Z' },
    ],
  });

  const bundle = normalizeEvidence({
    extraction,
    staticAnalysis,
    dynamicAnalysis,
  });

  const smsChain = bundle.evidence.find(
    (e) => e.indicator === 'corr-chain-sms-network-exfiltration',
  );
  assert.ok(smsChain, 'Expected dedicated cross-layer SMS correlation chain record');
  assert.equal(smsChain.related_evidence_ids.length >= 2, true);

  // Verify bidirectional linking on participating individual records
  for (const peerId of smsChain.related_evidence_ids) {
    const peer = bundle.evidence.find((e) => e.evidence_id === peerId);
    assert.ok(peer, `Expected peer evidence ${peerId} to remain preserved`);
    assert.equal(peer.related_evidence_ids.includes(smsChain.evidence_id), true);
  }

  // Verify confidence is NOT automatically mapped from severity (info signing metadata has high certainty 0.95)
  const infoSigning = bundle.evidence.find(
    (e) => e.indicator === 'signing_metadata_unverified',
  );
  assert.ok(infoSigning);
  assert.equal(infoSigning.severity, 'info');
  assert.equal(infoSigning.confidence, 0.95);
});

test('Stage 4: Data validation handles missing fields, invalid severity, invalid timestamps, and malformed records without silently dropping evidence', () => {
  const apk = buildSampleValidApk({ includeCert: true, multiDex: false });
  const extraction = extractApkFromBuffer(apk, { fileName: 'validation.apk' });
  const staticAnalysis = runStaticAnalysis(extraction);
  const dynamicAnalysis = importDynamicReport({
    source_tool: 'sandbox',
    network_requests: [{ url: 'https://example.org', timestamp: 'not-a-valid-date' }],
  });

  const bundle = normalizeEvidence({
    extraction,
    staticAnalysis,
    dynamicAnalysis,
    rawAdditionalFindings: [
      'non-object-malformed-string',
      {
        finding_id: 'partial-finding-1',
        // missing category, title, description
        severity: 'SUPER_EXTREME_INVALID',
        confidence: 9.5, // invalid > 1
        timestamp: 'garbage-timestamp',
        evidence: 'single-string-instead-of-array',
      },
    ],
  });

  const recovered = bundle.evidence.find((e) => e.indicator === 'partial-finding-1');
  assert.ok(recovered, 'Partial/malformed finding must be preserved rather than silently dropped');
  assert.equal(recovered.severity, 'info');
  assert.ok(recovered.confidence >= 0 && recovered.confidence <= 1);
  assert.equal(recovered.timestamp, null);
  assert.equal(recovered.raw_evidence_reference[0].origin_timestamp, 'garbage-timestamp');
  assert.deepEqual(recovered.supporting_evidence, ['single-string-instead-of-array']);

  const warningCodes = new Set(bundle.validation_warnings.map((w) => w.code));
  assert.equal(warningCodes.has('MALFORMED_RAW_FINDING'), true);
  assert.equal(warningCodes.has('MISSING_FIELD_RECOVERED'), true);
  assert.equal(warningCodes.has('INVALID_SEVERITY_COERCED'), true);
  assert.equal(warningCodes.has('INVALID_CONFIDENCE_RECOVERED'), true);
  assert.equal(warningCodes.has('INVALID_TIMESTAMP_SANITIZED'), true);
  assert.equal(warningCodes.has('MALFORMED_EVIDENCE_FIELD'), true);
});

test('Stage 4: Idempotency, SQLite persistence across restarts, and Stage 3->4 migration', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fraudlens-stage4-db-'));
  const dbPath = path.join(tmpDir, 'stage4.db');
  process.env.FRAUDLENS_DB_PATH = dbPath;

  try {
    // First simulate a pre-existing Stage 3 scan_analyses table lacking Stage 4 columns
    const legacyDb = new DatabaseSync(dbPath);
    legacyDb.exec(`
      CREATE TABLE scans (
        scan_id TEXT PRIMARY KEY,
        file_name TEXT NOT NULL,
        file_size_bytes INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        package_name TEXT,
        version_name TEXT,
        version_code TEXT,
        risk_level TEXT,
        risk_score REAL,
        ml_prediction TEXT,
        ml_probability REAL,
        status TEXT NOT NULL,
        report_json TEXT,
        created_at TEXT NOT NULL
      );
      CREATE TABLE scan_analyses (
        scan_id TEXT PRIMARY KEY,
        static_status TEXT NOT NULL,
        dynamic_status TEXT NOT NULL,
        static_analysis_json TEXT,
        dynamic_analysis_json TEXT,
        normalized_evidence_json TEXT,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
      );
    `);
    legacyDb.close();

    // Initialize via app db module (migrates cleanly)
    const apk = buildSampleValidApk({ includeCert: true, multiDex: true });
    const extraction = extractApkFromBuffer(apk, { fileName: 'persist.apk' });
    insertApkExtraction(extraction);

    const staticAnalysis = runStaticAnalysis(extraction);
    const dynamicAnalysis = importDynamicReport({
      source_tool: 'mobsf_dynamic',
      network_requests: [{ url: 'https://api.example-telemetry.org/collect', timestamp: '2026-12-06T09:00:00Z' }],
    });

    const norm1 = normalizeEvidence({
      extraction,
      staticAnalysis,
      dynamicAnalysis,
      normalizedAt: '2026-12-06T09:30:00.000Z',
    });
    const norm2 = normalizeEvidence({
      extraction,
      staticAnalysis,
      dynamicAnalysis,
      normalizedAt: '2026-12-06T09:35:00.000Z',
    });

    // Normalization determinism & idempotency
    assert.equal(norm1.input_digest, norm2.input_digest);
    assert.deepEqual(
      norm1.evidence.map((e) => e.evidence_id),
      norm2.evidence.map((e) => e.evidence_id),
    );

    const saved1 = upsertScanAnalysis({
      scan_id: extraction.scan_id,
      analyzed: true,
      static_status: 'completed',
      dynamic_status: 'imported',
      static_analysis: staticAnalysis,
      dynamic_analysis: dynamicAnalysis,
      normalized_evidence: norm1,
      updated_at: '2026-12-06T09:30:00.000Z',
    });
    const saved2 = upsertScanAnalysis({
      scan_id: extraction.scan_id,
      analyzed: true,
      static_status: 'completed',
      dynamic_status: 'imported',
      static_analysis: staticAnalysis,
      dynamic_analysis: dynamicAnalysis,
      normalized_evidence: norm2,
      updated_at: '2026-12-06T09:35:00.000Z',
    });
    assert.equal(saved2.updated_at, saved1.updated_at);

    const db = getDatabase();
    const rowCount = db
      .prepare(`SELECT COUNT(*) AS c FROM normalized_evidence_records WHERE scan_id = ?`)
      .get(extraction.scan_id) as { c: number };
    assert.equal(rowCount.c, norm1.evidence.length);

    // Simulate application restart
    closeDatabase();
    const reloaded = getNormalizedEvidenceByScanId(extraction.scan_id);
    assert.ok(reloaded);
    assert.equal(reloaded.schema_version, '4.0');
    assert.equal(reloaded.evidence.length, norm1.evidence.length);
    assert.equal(reloaded.evidence[0].evidence_id, norm1.evidence[0].evidence_id);
  } finally {
    closeDatabase();
    delete process.env.FRAUDLENS_DB_PATH;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Stage 4: ML feature extraction consistency and RAG structured query generation', () => {
  const apk = buildSampleValidApk({ includeCert: true, multiDex: true });
  const extraction = extractApkFromBuffer(apk, { fileName: 'ml_rag_iface.apk' });
  const staticAnalysis = runStaticAnalysis(extraction);
  const dynamicAnalysis = importDynamicReport({
    source_tool: 'mobsf_dynamic',
    network_requests: [{ url: 'http://198.51.100.42:8080/payload.bin' }],
  });

  const bundle = normalizeEvidence({ extraction, staticAnalysis, dynamicAnalysis });

  const vecA = extractMlFeatureVector(bundle, extraction);
  const vecB = extractMlFeatureVector(bundle, extraction);

  assert.equal(vecA.features.length, ML_FEATURE_DEFINITIONS.length);
  assert.equal(vecA.feature_names.length, 24);
  assert.deepEqual(vecA.features, vecB.features);
  assert.equal(vecA.feature_map.has_sms_capability_evidence, 1);
  assert.equal(vecA.feature_map.has_dynamic_code_loading_evidence, 1);
  assert.equal(vecA.feature_map.dynamic_analysis_available, 1);
  assert.equal(vecA.feature_map.target_sdk_version, 34);

  // Missing extraction falls back deterministically to target_sdk_version = -1
  const vecMissingSdk = extractMlFeatureVector(bundle, null);
  assert.equal(vecMissingSdk.feature_map.target_sdk_version, -1);

  // Empty evidence bundle yields deterministic 0-filled vector (except -1 target_sdk_version)
  const emptyBundle: NormalizedEvidenceBundle = {
    schema_version: '4.0',
    scan_id: 'empty-scan',
    input_digest: '0'.repeat(64),
    normalized_at: '2026-12-06T09:00:00.000Z',
    total_raw_findings: 0,
    total_normalized_evidence: 0,
    deduplicated_merged_count: 0,
    correlation_records_count: 0,
    counts_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    counts_by_source_layer: {
      apk_extraction: 0,
      static_analysis: 0,
      dynamic_analysis: 0,
      external_threat_intelligence: 0,
    },
    counts_by_epistemic_status: {
      static_indicator: 0,
      heuristic_suspicion: 0,
      observed_behaviour: 0,
      external_threat_intelligence: 0,
    },
    validation_warnings: [],
    evidence: [],
  };
  const emptyVec = extractMlFeatureVector(emptyBundle, null);
  assert.equal(emptyVec.features.every((v) => Number.isFinite(v)), true);
  assert.equal(emptyVec.feature_map.total_normalized_evidence, 0);
  assert.equal(emptyVec.feature_map.target_sdk_version, -1);

  // RAG query generation
  const ragQueries = buildRagThreatQueries(bundle, {
    packageName: extraction.package_name,
  });
  assert.equal(ragQueries.rag_context_version, '4.0');
  assert.equal(ragQueries.total_queries >= 4, true);
  assert.equal(
    ragQueries.queries.some((q) => q.topic === 'sms_otp_interception'),
    true,
  );
  assert.equal(
    ragQueries.queries.some((q) => q.topic === 'dynamic_code_loading_dropper'),
    true,
  );
  for (const q of ragQueries.queries) {
    assert.equal(q.source_evidence_ids.length >= 1, true);
    assert.equal(q.epistemic_filter.length >= 1, true);
  }
});

test('Stage 4: REST API serves /evidence, /features, and /rag-queries from persisted SQLite data', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fraudlens-stage4-api-'));
  process.env.FRAUDLENS_DB_PATH = path.join(tmpDir, 'stage4_api.db');

  const app = createBackendApp();
  const server = app.listen(0, '127.0.0.1');

  try {
    await new Promise<void>((resolve) => server.once('listening', () => resolve()));
    const { port } = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${port}`;

    const sampleApk = buildSampleValidApk({ includeCert: true, multiDex: true });
    const form = new FormData();
    form.append(
      'apk',
      new Blob([new Uint8Array(sampleApk)], { type: 'application/vnd.android.package-archive' }),
      'stage4_api.apk',
    );
    const uploadRes = await fetch(`${baseUrl}/api/scans/upload`, {
      method: 'POST',
      body: form,
    });
    assert.equal(uploadRes.status, 201);
    const uploaded = (await uploadRes.json()) as { scan_id: string };

    // Before analysis, /evidence returns 409
    const preEvRes = await fetch(`${baseUrl}/api/scans/${uploaded.scan_id}/evidence`);
    assert.equal(preEvRes.status, 409);

    // Run static analysis
    const analyzeRes = await fetch(`${baseUrl}/api/scans/${uploaded.scan_id}/analyze`, {
      method: 'POST',
    });
    assert.equal(analyzeRes.status, 200);

    const evRes = await fetch(`${baseUrl}/api/scans/${uploaded.scan_id}/evidence`);
    assert.equal(evRes.status, 200);
    const evBody = (await evRes.json()) as NormalizedEvidenceBundle;
    assert.equal(evBody.schema_version, '4.0');
    assert.equal(evBody.evidence.length > 0, true);

    const featRes = await fetch(`${baseUrl}/api/scans/${uploaded.scan_id}/features`);
    assert.equal(featRes.status, 200);
    const featBody = (await featRes.json()) as { features: number[]; feature_names: string[] };
    assert.equal(featBody.features.length, 24);
    assert.equal(featBody.feature_names.length, 24);

    const ragRes = await fetch(`${baseUrl}/api/scans/${uploaded.scan_id}/rag-queries`);
    assert.equal(ragRes.status, 200);
    const ragBody = (await ragRes.json()) as { total_queries: number; queries: unknown[] };
    assert.equal(ragBody.total_queries >= 4, true);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    closeDatabase();
    delete process.env.FRAUDLENS_DB_PATH;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
