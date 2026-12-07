import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createUnavailableDynamicAnalysis } from '../apk_analyzer/dynamic/dynamicAnalyzer';
import type {
  DynamicAnalysisResult,
  EvidenceSeverity,
  EvidenceSourceType,
  FullScanAnalysisRecord,
  NormalizedEvidenceBundle,
  NormalizedEvidenceItem,
  RawEvidenceReference,
  StaticAnalysisResult,
} from '../apk_analyzer/analysisTypes';
import type { ApkExtractionOutput } from '../apk_analyzer/types';
import type {
  DatasetProvenanceSummary,
  FeatureImportanceEntry,
  MalwareClassLabel,
  MlPredictionRecord,
  ModelEvaluationMetrics,
  ModelRegistrySummary,
  PersistedRandomForestModel,
  RandomForestHyperparameters,
} from '../ml_engine/types';

export interface ScanRecordSummary {
  scan_id: string;
  file_name: string;
  file_size_bytes: number;
  sha256: string;
  package_name: string | null;
  version_name: string | null;
  version_code: string | null;
  risk_level: string | null;
  risk_score: number | null;
  ml_prediction: string | null;
  status: string;
  created_at: string;
}

export interface ScanRecordDetail extends ScanRecordSummary {
  extraction: ApkExtractionOutput | null;
}

export interface DatabaseStatus {
  connected: boolean;
  engine: 'sqlite';
  dbPath: string;
  scanCount: number;
}

let dbInstance: DatabaseSync | null = null;
let activeDbPath: string | null = null;

export function resolveDatabasePath(): string {
  if (process.env.FRAUDLENS_DB_PATH && process.env.FRAUDLENS_DB_PATH.trim().length > 0) {
    return path.resolve(process.env.FRAUDLENS_DB_PATH);
  }
  return path.resolve(process.cwd(), 'database', 'fraudlens.db');
}

export function getDatabase(): DatabaseSync {
  const targetPath = resolveDatabasePath();
  if (dbInstance && activeDbPath === targetPath) {
    return dbInstance;
  }

  if (dbInstance) {
    dbInstance.close();
    dbInstance = null;
  }

  if (targetPath !== ':memory:') {
    const dir = path.dirname(targetPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
  }

  const db = new DatabaseSync(targetPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA busy_timeout = 5000;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS scans (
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

    CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_scans_sha256 ON scans(sha256);

    CREATE TABLE IF NOT EXISTS scan_analyses (
      scan_id TEXT PRIMARY KEY,
      schema_version TEXT NOT NULL DEFAULT '4.0',
      input_digest TEXT,
      static_status TEXT NOT NULL,
      dynamic_status TEXT NOT NULL,
      static_analysis_json TEXT,
      dynamic_analysis_json TEXT,
      normalized_evidence_json TEXT,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS normalized_evidence_records (
      scan_id TEXT NOT NULL,
      evidence_id TEXT NOT NULL,
      schema_version TEXT NOT NULL,
      category TEXT NOT NULL,
      indicator TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      severity TEXT NOT NULL,
      severity_basis TEXT NOT NULL,
      confidence REAL NOT NULL,
      confidence_basis TEXT NOT NULL,
      source_type TEXT NOT NULL,
      source_file TEXT,
      detection_method TEXT NOT NULL,
      epistemic_status TEXT NOT NULL,
      timestamp TEXT,
      raw_evidence_reference_json TEXT NOT NULL,
      related_evidence_ids_json TEXT NOT NULL,
      supporting_evidence_json TEXT NOT NULL,
      evidence_sources_json TEXT NOT NULL,
      limitations TEXT NOT NULL,
      deduplicated_count INTEGER NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (scan_id, evidence_id),
      FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_norm_ev_scan_id ON normalized_evidence_records(scan_id);

    CREATE TABLE IF NOT EXISTS ml_models (
      model_id TEXT PRIMARY KEY,
      model_version TEXT NOT NULL,
      algorithm TEXT NOT NULL,
      feature_schema_version TEXT NOT NULL,
      artifact_path TEXT NOT NULL,
      is_active INTEGER NOT NULL DEFAULT 0,
      training_sample_count INTEGER NOT NULL,
      class_distribution_json TEXT NOT NULL,
      training_dataset_json TEXT NOT NULL,
      hyperparameters_json TEXT NOT NULL,
      evaluation_metrics_json TEXT NOT NULL,
      feature_importance_json TEXT NOT NULL,
      limitations_json TEXT NOT NULL,
      random_seed INTEGER NOT NULL,
      trained_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_ml_models_active ON ml_models(is_active, trained_at DESC);

    CREATE TABLE IF NOT EXISTS ml_predictions (
      prediction_id TEXT PRIMARY KEY,
      scan_id TEXT NOT NULL,
      model_id TEXT NOT NULL,
      model_version TEXT NOT NULL,
      algorithm TEXT NOT NULL,
      feature_schema_version TEXT NOT NULL,
      predicted_class TEXT NOT NULL,
      benign_probability REAL NOT NULL,
      malicious_probability REAL NOT NULL,
      probability_calibration_note TEXT NOT NULL,
      feature_vector_json TEXT NOT NULL,
      feature_importance_json TEXT NOT NULL,
      predicted_at TEXT NOT NULL,
      FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_ml_pred_scan_time ON ml_predictions(scan_id, predicted_at DESC);
  `);

  // Safe migration for existing Stage 3 scan_analyses tables missing Stage 4 columns
  const cols = db
    .prepare(`PRAGMA table_info(scan_analyses)`)
    .all() as Array<{ name: string }>;
  const colNames = new Set(cols.map((c) => c.name));
  if (!colNames.has('schema_version')) {
    db.exec(`ALTER TABLE scan_analyses ADD COLUMN schema_version TEXT NOT NULL DEFAULT '3.0'`);
  }
  if (!colNames.has('input_digest')) {
    db.exec(`ALTER TABLE scan_analyses ADD COLUMN input_digest TEXT`);
  }

  dbInstance = db;
  activeDbPath = targetPath;
  return db;
}

export function getDatabaseStatus(): DatabaseStatus {
  const db = getDatabase();
  const row = db.prepare('SELECT COUNT(*) AS count FROM scans').get() as { count: number };
  return {
    connected: true,
    engine: 'sqlite',
    dbPath: activeDbPath ?? resolveDatabasePath(),
    scanCount: Number(row?.count ?? 0),
  };
}

export function insertApkExtraction(extraction: ApkExtractionOutput): ScanRecordSummary {
  const db = getDatabase();
  const createdAt = new Date().toISOString();
  const status =
    extraction.extraction_status === 'completed_with_warnings'
      ? 'extracted_with_warnings'
      : 'extracted';

  db.prepare(
    `INSERT INTO scans (
      scan_id, file_name, file_size_bytes, sha256,
      package_name, version_name, version_code,
      risk_level, risk_score, ml_prediction, ml_probability,
      status, report_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    extraction.scan_id,
    extraction.file_name,
    extraction.file_size,
    extraction.sha256,
    extraction.package_name,
    extraction.version_name,
    extraction.version_code,
    null,
    null,
    null,
    null,
    status,
    JSON.stringify(extraction),
    createdAt,
  );

  return {
    scan_id: extraction.scan_id,
    file_name: extraction.file_name,
    file_size_bytes: extraction.file_size,
    sha256: extraction.sha256,
    package_name: extraction.package_name,
    version_name: extraction.version_name,
    version_code: extraction.version_code,
    risk_level: null,
    risk_score: null,
    ml_prediction: null,
    status,
    created_at: createdAt,
  };
}

export function listScans(limit = 50): ScanRecordSummary[] {
  const db = getDatabase();
  const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
  const rows = db
    .prepare(
      `SELECT scan_id, file_name, file_size_bytes, sha256, package_name,
              version_name, version_code, risk_level, risk_score, ml_prediction,
              status, created_at
       FROM scans
       ORDER BY created_at DESC
       LIMIT ?`,
    )
    .all(safeLimit) as unknown as ScanRecordSummary[];
  return rows;
}

export function getScanById(scanId: string): ScanRecordDetail | null {
  const db = getDatabase();
  const row = db
    .prepare(
      `SELECT scan_id, file_name, file_size_bytes, sha256, package_name,
              version_name, version_code, risk_level, risk_score, ml_prediction,
              status, report_json, created_at
       FROM scans
       WHERE scan_id = ?
       LIMIT 1`,
    )
    .get(scanId) as
    | (ScanRecordSummary & { report_json: string | null })
    | undefined;

  if (!row) {
    return null;
  }

  let parsedExtraction: ApkExtractionOutput | null = null;
  if (row.report_json) {
    try {
      parsedExtraction = JSON.parse(row.report_json) as ApkExtractionOutput;
    } catch {
      parsedExtraction = null;
    }
  }

  return {
    scan_id: row.scan_id,
    file_name: row.file_name,
    file_size_bytes: row.file_size_bytes,
    sha256: row.sha256,
    package_name: row.package_name,
    version_name: row.version_name,
    version_code: row.version_code,
    risk_level: row.risk_level,
    risk_score: row.risk_score,
    ml_prediction: row.ml_prediction,
    status: row.status,
    created_at: row.created_at,
    extraction: parsedExtraction,
  };
}

export function upsertScanAnalysis(record: FullScanAnalysisRecord): FullScanAnalysisRecord {
  const db = getDatabase();
  const schemaVersion = record.normalized_evidence?.schema_version ?? '4.0';
  const inputDigest = record.normalized_evidence?.input_digest ?? null;

  const existingRow = db
    .prepare(
      `SELECT input_digest, updated_at, normalized_evidence_json
       FROM scan_analyses
       WHERE scan_id = ?
       LIMIT 1`,
    )
    .get(record.scan_id) as
    | {
        input_digest: string | null;
        updated_at: string;
        normalized_evidence_json: string | null;
      }
    | undefined;

  // Idempotency guard: if exact input_digest is already persisted with matching normalized records, return stored timestamp cleanly
  if (
    inputDigest &&
    existingRow?.input_digest === inputDigest &&
    existingRow.normalized_evidence_json
  ) {
    const existingCountRow = db
      .prepare(
        `SELECT COUNT(*) AS count FROM normalized_evidence_records WHERE scan_id = ?`,
      )
      .get(record.scan_id) as { count: number };
    const expectedCount = record.normalized_evidence?.evidence.length ?? 0;
    if (Number(existingCountRow?.count ?? 0) === expectedCount) {
      const storedBundle = JSON.parse(
        existingRow.normalized_evidence_json,
      ) as NormalizedEvidenceBundle;
      return {
        ...record,
        normalized_evidence: storedBundle,
        updated_at: existingRow.updated_at,
      };
    }
  }

  const updatedAt = record.updated_at || new Date().toISOString();

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `INSERT INTO scan_analyses (
        scan_id, schema_version, input_digest, static_status, dynamic_status,
        static_analysis_json, dynamic_analysis_json, normalized_evidence_json, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(scan_id) DO UPDATE SET
        schema_version = excluded.schema_version,
        input_digest = excluded.input_digest,
        static_status = excluded.static_status,
        dynamic_status = excluded.dynamic_status,
        static_analysis_json = excluded.static_analysis_json,
        dynamic_analysis_json = excluded.dynamic_analysis_json,
        normalized_evidence_json = excluded.normalized_evidence_json,
        updated_at = excluded.updated_at`,
    ).run(
      record.scan_id,
      schemaVersion,
      inputDigest,
      record.static_status,
      record.dynamic_status,
      record.static_analysis ? JSON.stringify(record.static_analysis) : null,
      JSON.stringify(record.dynamic_analysis),
      record.normalized_evidence ? JSON.stringify(record.normalized_evidence) : null,
      updatedAt,
    );

    db.prepare(`DELETE FROM normalized_evidence_records WHERE scan_id = ?`).run(
      record.scan_id,
    );

    if (record.normalized_evidence) {
      const insertStmt = db.prepare(
        `INSERT INTO normalized_evidence_records (
          scan_id, evidence_id, schema_version, category, indicator, title, description,
          severity, severity_basis, confidence, confidence_basis, source_type, source_file,
          detection_method, epistemic_status, timestamp, raw_evidence_reference_json,
          related_evidence_ids_json, supporting_evidence_json, evidence_sources_json,
          limitations, deduplicated_count, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );

      for (const item of record.normalized_evidence.evidence) {
        insertStmt.run(
          item.scan_id,
          item.evidence_id,
          item.schema_version,
          item.category,
          item.indicator,
          item.title,
          item.description,
          item.severity,
          item.severity_basis,
          item.confidence,
          item.confidence_basis,
          item.source_type,
          item.source_file,
          item.detection_method,
          item.epistemic_status,
          item.timestamp,
          JSON.stringify(item.raw_evidence_reference),
          JSON.stringify(item.related_evidence_ids),
          JSON.stringify(item.supporting_evidence),
          JSON.stringify(item.evidence_sources),
          item.limitations,
          item.deduplicated_count,
          updatedAt,
        );
      }
    }

    const nextScanStatus =
      record.dynamic_status === 'imported' ? 'analyzed_with_dynamic' : 'analyzed';
    db.prepare(`UPDATE scans SET status = ? WHERE scan_id = ?`).run(
      nextScanStatus,
      record.scan_id,
    );

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return {
    ...record,
    updated_at: updatedAt,
  };
}

export function getNormalizedEvidenceByScanId(
  scanId: string,
): NormalizedEvidenceBundle | null {
  const analysis = getScanAnalysis(scanId);
  if (!analysis?.normalized_evidence) {
    return null;
  }

  const db = getDatabase();
  const rows = db
    .prepare(
      `SELECT scan_id, evidence_id, schema_version, category, indicator, title, description,
              severity, severity_basis, confidence, confidence_basis, source_type, source_file,
              detection_method, epistemic_status, timestamp, raw_evidence_reference_json,
              related_evidence_ids_json, supporting_evidence_json, evidence_sources_json,
              limitations, deduplicated_count
       FROM normalized_evidence_records
       WHERE scan_id = ?`,
    )
    .all(scanId) as Array<{
    scan_id: string;
    evidence_id: string;
    schema_version: '4.0';
    category: string;
    indicator: string;
    title: string;
    description: string;
    severity: EvidenceSeverity;
    severity_basis: string;
    confidence: number;
    confidence_basis: string;
    source_type: EvidenceSourceType;
    source_file: string | null;
    detection_method: NormalizedEvidenceItem['detection_method'];
    epistemic_status: NormalizedEvidenceItem['epistemic_status'];
    timestamp: string | null;
    raw_evidence_reference_json: string;
    related_evidence_ids_json: string;
    supporting_evidence_json: string;
    evidence_sources_json: string;
    limitations: string;
    deduplicated_count: number;
  }>;

  if (rows.length === 0) {
    return analysis.normalized_evidence;
  }

  const rowMap = new Map<string, NormalizedEvidenceItem>();
  for (const r of rows) {
    rowMap.set(r.evidence_id, {
      evidence_id: r.evidence_id,
      scan_id: r.scan_id,
      schema_version: r.schema_version,
      category: r.category,
      indicator: r.indicator,
      title: r.title,
      description: r.description,
      severity: r.severity,
      severity_basis: r.severity_basis,
      confidence: r.confidence,
      confidence_basis: r.confidence_basis,
      source_type: r.source_type,
      source_file: r.source_file,
      source_layer: r.source_type,
      evidence_sources: JSON.parse(r.evidence_sources_json) as string[],
      detection_method: r.detection_method,
      epistemic_status: r.epistemic_status,
      timestamp: r.timestamp,
      raw_evidence_reference: JSON.parse(
        r.raw_evidence_reference_json,
      ) as RawEvidenceReference[],
      related_evidence_ids: JSON.parse(r.related_evidence_ids_json) as string[],
      supporting_evidence: JSON.parse(r.supporting_evidence_json) as string[],
      limitations: r.limitations,
      deduplicated_count: r.deduplicated_count,
    });
  }

  const ordered = analysis.normalized_evidence.evidence.map(
    (item) => rowMap.get(item.evidence_id) ?? item,
  );

  return {
    ...analysis.normalized_evidence,
    evidence: ordered,
  };
}

export function getScanAnalysis(scanId: string): FullScanAnalysisRecord | null {
  const db = getDatabase();
  const row = db
    .prepare(
      `SELECT scan_id, static_status, dynamic_status,
              static_analysis_json, dynamic_analysis_json,
              normalized_evidence_json, updated_at
       FROM scan_analyses
       WHERE scan_id = ?
       LIMIT 1`,
    )
    .get(scanId) as
    | {
        scan_id: string;
        static_status: 'pending' | 'completed';
        dynamic_status: 'unavailable' | 'imported';
        static_analysis_json: string | null;
        dynamic_analysis_json: string | null;
        normalized_evidence_json: string | null;
        updated_at: string;
      }
    | undefined;

  if (!row) {
    return null;
  }

  let staticAnalysis: StaticAnalysisResult | null = null;
  let dynamicAnalysis: DynamicAnalysisResult = createUnavailableDynamicAnalysis();
  let normalizedEvidence: NormalizedEvidenceBundle | null = null;

  if (row.static_analysis_json) {
    try {
      staticAnalysis = JSON.parse(row.static_analysis_json) as StaticAnalysisResult;
    } catch {
      staticAnalysis = null;
    }
  }

  if (row.dynamic_analysis_json) {
    try {
      dynamicAnalysis = JSON.parse(row.dynamic_analysis_json) as DynamicAnalysisResult;
    } catch {
      dynamicAnalysis = createUnavailableDynamicAnalysis();
    }
  }

  if (row.normalized_evidence_json) {
    try {
      normalizedEvidence = JSON.parse(
        row.normalized_evidence_json,
      ) as NormalizedEvidenceBundle;
    } catch {
      normalizedEvidence = null;
    }
  }

  return {
    scan_id: row.scan_id,
    analyzed: row.static_status === 'completed',
    static_status: row.static_status,
    dynamic_status: row.dynamic_status,
    static_analysis: staticAnalysis,
    dynamic_analysis: dynamicAnalysis,
    normalized_evidence: normalizedEvidence,
    updated_at: row.updated_at,
  };
}

export function registerMlModel(
  model: PersistedRandomForestModel,
  artifactPath: string,
  activate = true,
): ModelRegistrySummary {
  const db = getDatabase();
  db.exec('BEGIN IMMEDIATE');
  try {
    if (activate) {
      db.prepare(`UPDATE ml_models SET is_active = 0`).run();
    }

    db.prepare(
      `INSERT INTO ml_models (
        model_id, model_version, algorithm, feature_schema_version, artifact_path,
        is_active, training_sample_count, class_distribution_json, training_dataset_json,
        hyperparameters_json, evaluation_metrics_json, feature_importance_json,
        limitations_json, random_seed, trained_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(model_id) DO UPDATE SET
        model_version = excluded.model_version,
        algorithm = excluded.algorithm,
        feature_schema_version = excluded.feature_schema_version,
        artifact_path = excluded.artifact_path,
        is_active = excluded.is_active,
        training_sample_count = excluded.training_sample_count,
        class_distribution_json = excluded.class_distribution_json,
        training_dataset_json = excluded.training_dataset_json,
        hyperparameters_json = excluded.hyperparameters_json,
        evaluation_metrics_json = excluded.evaluation_metrics_json,
        feature_importance_json = excluded.feature_importance_json,
        limitations_json = excluded.limitations_json,
        random_seed = excluded.random_seed,
        trained_at = excluded.trained_at`,
    ).run(
      model.model_id,
      model.model_version,
      model.algorithm,
      model.feature_schema_version,
      artifactPath,
      activate ? 1 : 0,
      model.training_sample_count,
      JSON.stringify(model.class_distribution),
      JSON.stringify(model.training_dataset),
      JSON.stringify(model.hyperparameters),
      JSON.stringify(model.evaluation_metrics),
      JSON.stringify(model.feature_importance),
      JSON.stringify(model.limitations),
      model.random_seed,
      model.trained_at,
    );

    db.exec('COMMIT');
    try {
      db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
    } catch {
      // Ignore checkpoint errors on in-memory databases
    }
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return {
    available: true,
    model_id: model.model_id,
    model_version: model.model_version,
    algorithm: model.algorithm,
    feature_schema_version: model.feature_schema_version,
    artifact_path: artifactPath,
    training_dataset: model.training_dataset,
    training_sample_count: model.training_sample_count,
    class_distribution: model.class_distribution,
    hyperparameters: model.hyperparameters,
    evaluation_metrics: model.evaluation_metrics,
    feature_importance: model.feature_importance,
    trained_at: model.trained_at,
    random_seed: model.random_seed,
    limitations: model.limitations,
  };
}

export function getActiveMlModelSummary(): ModelRegistrySummary | null {
  const db = getDatabase();
  const row = db
    .prepare(
      `SELECT model_id, model_version, algorithm, feature_schema_version, artifact_path,
              training_sample_count, class_distribution_json, training_dataset_json,
              hyperparameters_json, evaluation_metrics_json, feature_importance_json,
              limitations_json, random_seed, trained_at
       FROM ml_models
       WHERE is_active = 1
       ORDER BY trained_at DESC
       LIMIT 1`,
    )
    .get() as
    | {
        model_id: string;
        model_version: string;
        algorithm: 'RandomForestClassifier';
        feature_schema_version: string;
        artifact_path: string;
        training_sample_count: number;
        class_distribution_json: string;
        training_dataset_json: string;
        hyperparameters_json: string;
        evaluation_metrics_json: string;
        feature_importance_json: string;
        limitations_json: string;
        random_seed: number;
        trained_at: string;
      }
    | undefined;

  if (!row) {
    return null;
  }

  return {
    available: true,
    model_id: row.model_id,
    model_version: row.model_version,
    algorithm: row.algorithm,
    feature_schema_version: row.feature_schema_version,
    artifact_path: row.artifact_path,
    training_dataset: JSON.parse(row.training_dataset_json) as DatasetProvenanceSummary,
    training_sample_count: row.training_sample_count,
    class_distribution: JSON.parse(row.class_distribution_json) as Record<
      MalwareClassLabel,
      number
    >,
    hyperparameters: JSON.parse(row.hyperparameters_json) as RandomForestHyperparameters,
    evaluation_metrics: JSON.parse(row.evaluation_metrics_json) as ModelEvaluationMetrics,
    feature_importance: JSON.parse(row.feature_importance_json) as FeatureImportanceEntry[],
    trained_at: row.trained_at,
    random_seed: row.random_seed,
    limitations: JSON.parse(row.limitations_json) as string[],
  };
}

export function insertMlPrediction(record: MlPredictionRecord): MlPredictionRecord {
  const db = getDatabase();
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `INSERT INTO ml_predictions (
        prediction_id, scan_id, model_id, model_version, algorithm,
        feature_schema_version, predicted_class, benign_probability,
        malicious_probability, probability_calibration_note,
        feature_vector_json, feature_importance_json, predicted_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      record.prediction_id,
      record.scan_id,
      record.model_id,
      record.model_version,
      record.algorithm,
      record.feature_schema_version,
      record.predicted_class,
      record.benign_probability,
      record.malicious_probability,
      record.probability_calibration_note,
      JSON.stringify(record.feature_vector),
      JSON.stringify(record.feature_importance),
      record.predicted_at,
    );

    db.prepare(
      `UPDATE scans SET ml_prediction = ?, ml_probability = ? WHERE scan_id = ?`,
    ).run(record.predicted_class, record.malicious_probability, record.scan_id);

    db.exec('COMMIT');
    try {
      db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
    } catch {
      // Ignore checkpoint errors on in-memory databases
    }
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return record;
}

export function getLatestMlPredictionByScanId(scanId: string): MlPredictionRecord | null {
  const db = getDatabase();
  const row = db
    .prepare(
      `SELECT prediction_id, scan_id, model_id, model_version, algorithm,
              feature_schema_version, predicted_class, benign_probability,
              malicious_probability, probability_calibration_note,
              feature_vector_json, feature_importance_json, predicted_at
       FROM ml_predictions
       WHERE scan_id = ?
       ORDER BY predicted_at DESC
       LIMIT 1`,
    )
    .get(scanId) as
    | {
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
        feature_vector_json: string;
        feature_importance_json: string;
        predicted_at: string;
      }
    | undefined;

  if (!row) {
    return null;
  }

  return {
    prediction_id: row.prediction_id,
    scan_id: row.scan_id,
    model_id: row.model_id,
    model_version: row.model_version,
    algorithm: row.algorithm,
    feature_schema_version: row.feature_schema_version,
    predicted_class: row.predicted_class,
    benign_probability: row.benign_probability,
    malicious_probability: row.malicious_probability,
    probability_calibration_note: row.probability_calibration_note,
    feature_vector: JSON.parse(row.feature_vector_json) as number[],
    feature_importance: JSON.parse(row.feature_importance_json) as FeatureImportanceEntry[],
    predicted_at: row.predicted_at,
  };
}

export function closeDatabase(): void {
  if (dbInstance) {
    try {
      dbInstance.exec('PRAGMA wal_checkpoint(TRUNCATE);');
    } catch {
      // Ignore checkpoint errors on close
    }
    dbInstance.close();
    dbInstance = null;
    activeDbPath = null;
  }
}
