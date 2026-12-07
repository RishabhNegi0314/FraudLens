import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Router, type NextFunction, type Request, type Response } from 'express';
import multer from 'multer';
import {
  ApkExtractionError,
  createUnavailableDynamicAnalysis,
  DynamicReportValidationError,
  extractApkFromFile,
  importDynamicReport,
  runStaticAnalysis,
} from '../../apk_analyzer/index';
import type { FullScanAnalysisRecord } from '../../apk_analyzer/analysisTypes';
import {
  getLatestMlPredictionByScanId,
  getNormalizedEvidenceByScanId,
  getScanAnalysis,
  getScanById,
  insertApkExtraction,
  listScans,
  upsertScanAnalysis,
} from '../../database/db';
import {
  extractMlFeatureVector,
  getActiveModelRegistryStatus,
  IncompatibleFeatureSchemaError,
  ModelUnavailableError,
  runMlInferenceForScan,
} from '../../ml_engine/index';
import { buildRagThreatQueries } from '../../rag_engine/index';
import { getBackendConfig } from '../config';
import { normalizeEvidence } from '../evidenceNormalizer';

export const scansRouter = Router();

const SCAN_ID_REGEX = /^[a-zA-Z0-9_-]{4,80}$/;
const UPLOAD_UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CHUNK_SIZE_BYTES = 8 * 1024 * 1024;
const MAX_CHUNKS = 32;

function createApkUploader(maxBytesOverride?: number) {
  const config = getBackendConfig();
  if (!fs.existsSync(config.uploadTempDir)) {
    fs.mkdirSync(config.uploadTempDir, { recursive: true });
  }

  return multer({
    dest: config.uploadTempDir,
    limits: {
      fileSize: maxBytesOverride ?? config.maxApkSizeBytes,
      files: 1,
    },
  });
}

async function cleanupStaleChunkSessions(baseTempDir: string): Promise<void> {
  try {
    const entries = await fs.promises.readdir(baseTempDir, { withFileTypes: true });
    const cutoff = Date.now() - 30 * 60 * 1000;
    for (const entry of entries) {
      if (entry.isDirectory() && entry.name.startsWith('chunk_')) {
        const dirPath = path.join(baseTempDir, entry.name);
        const stat = await fs.promises.stat(dirPath).catch(() => null);
        if (stat && stat.mtimeMs < cutoff) {
          await fs.promises.rm(dirPath, { recursive: true, force: true }).catch(() => {});
        }
      }
    }
  } catch {
    // Ignore cleanup sweep errors
  }
}

function resolveChunkSessionDir(baseTempDir: string, uploadId: string): string | null {
  if (!UPLOAD_UUID_REGEX.test(uploadId)) {
    return null;
  }
  const resolvedBase = path.resolve(baseTempDir);
  const candidate = path.resolve(resolvedBase, `chunk_${uploadId}`);
  if (!candidate.startsWith(resolvedBase + path.sep)) {
    return null;
  }
  return candidate;
}

scansRouter.get('/scans', (req, res) => {
  try {
    const rawLimit = Number(req.query.limit ?? 50);
    const limit = Number.isFinite(rawLimit) ? rawLimit : 50;
    const scans = listScans(limit);
    res.status(200).json({
      scans,
      total: scans.length,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to load scan history';
    res.status(500).json({
      error: message,
    });
  }
});

scansRouter.get('/scans/:scanId', (req, res) => {
  const scanId = req.params.scanId?.trim() ?? '';
  if (!SCAN_ID_REGEX.test(scanId)) {
    res.status(400).json({ error: 'Invalid scan_id parameter.' });
    return;
  }

  try {
    const detail = getScanById(scanId);
    if (!detail) {
      res.status(404).json({ error: 'Scan record not found.' });
      return;
    }
    res.status(200).json(detail);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to load scan details';
    res.status(500).json({ error: message });
  }
});

scansRouter.post(
  '/scans/upload',
  (req: Request, res: Response, next: NextFunction) => {
    const config = getBackendConfig();
    const upload = createApkUploader().single('apk');
    upload(req, res, (err: unknown) => {
      if (err instanceof multer.MulterError) {
        req.resume();
        if (err.code === 'LIMIT_FILE_SIZE') {
          res.status(413).json({
            code: 'FILE_TOO_LARGE',
            error: `Uploaded file exceeds the ${Math.round(
              config.maxApkSizeBytes / (1024 * 1024),
            )} MB maximum APK size limit.`,
          });
          return;
        }
        res.status(400).json({
          code: err.code,
          error: err.message,
        });
        return;
      }
      if (err) {
        req.resume();
        res.status(400).json({
          code: 'UPLOAD_ERROR',
          error: err instanceof Error ? err.message : 'Multipart upload failed.',
        });
        return;
      }
      next();
    });
  },
  async (req: Request, res: Response) => {
    const config = getBackendConfig();
    const uploadedFile = req.file;

    if (!uploadedFile) {
      res.status(400).json({
        code: 'MISSING_FILE',
        error: 'No APK file provided. Send multipart/form-data with field name "apk".',
      });
      return;
    }

    const baseTempDir = path.resolve(config.uploadTempDir);
    const resolvedTempPath = path.resolve(uploadedFile.path);

    try {
      if (!resolvedTempPath.startsWith(baseTempDir + path.sep)) {
        res.status(400).json({
          code: 'INVALID_TEMP_PATH',
          error: 'Temporary upload path failed directory confinement check.',
        });
        return;
      }

      const safeFileName = path.basename(uploadedFile.originalname || 'upload.apk');
      const extraction = await extractApkFromFile(resolvedTempPath, {
        fileName: safeFileName,
        maxFileSizeBytes: config.maxApkSizeBytes,
      });

      const summary = insertApkExtraction(extraction);

      res.status(201).json({
        ...extraction,
        status: summary.status,
        created_at: summary.created_at,
      });
    } catch (err) {
      if (err instanceof ApkExtractionError) {
        res.status(err.statusCode).json({
          code: err.code,
          error: err.message,
        });
        return;
      }
      res.status(500).json({
        code: 'EXTRACTION_INTERNAL_ERROR',
        error: err instanceof Error ? err.message : 'Unexpected error extracting APK.',
      });
    } finally {
      await fs.promises.unlink(resolvedTempPath).catch(() => {});
    }
  },
);

scansRouter.post('/scans/upload/init', async (req: Request, res: Response) => {
  const config = getBackendConfig();
  const rawName = typeof req.body?.fileName === 'string' ? req.body.fileName : '';
  const safeFileName = path.basename(rawName.trim());
  const totalSize = Number(req.body?.totalSize);
  const totalChunks = Number(req.body?.totalChunks);

  if (!safeFileName || !safeFileName.toLowerCase().endsWith('.apk')) {
    res.status(400).json({
      code: 'INVALID_EXTENSION',
      error: 'Invalid file extension. Only Android .apk files are supported.',
    });
    return;
  }

  if (!Number.isInteger(totalSize) || totalSize <= 0) {
    res.status(400).json({
      code: 'EMPTY_FILE',
      error: 'Uploaded APK file is empty (0 bytes).',
    });
    return;
  }

  if (totalSize > config.maxApkSizeBytes) {
    res.status(413).json({
      code: 'FILE_TOO_LARGE',
      error: `Uploaded file exceeds the ${Math.round(
        config.maxApkSizeBytes / (1024 * 1024),
      )} MB maximum APK size limit.`,
    });
    return;
  }

  if (!Number.isInteger(totalChunks) || totalChunks < 1 || totalChunks > MAX_CHUNKS) {
    res.status(400).json({
      code: 'INVALID_CHUNK_COUNT',
      error: `Invalid chunk count (must be 1..${MAX_CHUNKS}).`,
    });
    return;
  }

  if (!fs.existsSync(config.uploadTempDir)) {
    fs.mkdirSync(config.uploadTempDir, { recursive: true });
  }
  await cleanupStaleChunkSessions(config.uploadTempDir);

  const uploadId = crypto.randomUUID();
  const sessionDir = resolveChunkSessionDir(config.uploadTempDir, uploadId);
  if (!sessionDir) {
    res.status(500).json({ error: 'Unable to initialize chunk upload directory.' });
    return;
  }

  await fs.promises.mkdir(sessionDir, { recursive: true });
  await fs.promises.writeFile(
    path.join(sessionDir, 'meta.json'),
    JSON.stringify({
      fileName: safeFileName,
      totalSize,
      totalChunks,
      createdAt: new Date().toISOString(),
    }),
    'utf8',
  );

  res.status(200).json({
    uploadId,
    chunkSizeBytes: CHUNK_SIZE_BYTES,
  });
});

scansRouter.post(
  '/scans/upload/:uploadId/chunk/:chunkIndex',
  (req: Request, res: Response, next: NextFunction) => {
    const upload = createApkUploader(CHUNK_SIZE_BYTES + 1024 * 1024).single('chunk');
    upload(req, res, (err: unknown) => {
      if (err instanceof multer.MulterError) {
        req.resume();
        res.status(err.code === 'LIMIT_FILE_SIZE' ? 413 : 400).json({
          code: err.code,
          error: err.message,
        });
        return;
      }
      if (err) {
        req.resume();
        res.status(400).json({
          code: 'CHUNK_UPLOAD_ERROR',
          error: err instanceof Error ? err.message : 'Chunk upload failed.',
        });
        return;
      }
      next();
    });
  },
  async (req: Request, res: Response) => {
    const config = getBackendConfig();
    const uploadId = req.params.uploadId?.trim() ?? '';
    const chunkIndex = Number(req.params.chunkIndex);
    const uploadedChunk = req.file;

    if (!uploadedChunk) {
      res.status(400).json({
        code: 'MISSING_CHUNK',
        error: 'No chunk binary provided.',
      });
      return;
    }

    const baseTempDir = path.resolve(config.uploadTempDir);
    const resolvedChunkPath = path.resolve(uploadedChunk.path);

    try {
      const sessionDir = resolveChunkSessionDir(baseTempDir, uploadId);
      if (!sessionDir || !fs.existsSync(path.join(sessionDir, 'meta.json'))) {
        res.status(404).json({
          code: 'UPLOAD_SESSION_NOT_FOUND',
          error: 'Chunk upload session expired or does not exist.',
        });
        return;
      }

      const meta = JSON.parse(
        await fs.promises.readFile(path.join(sessionDir, 'meta.json'), 'utf8'),
      ) as { totalChunks: number };

      if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex >= meta.totalChunks) {
        res.status(400).json({
          code: 'INVALID_CHUNK_INDEX',
          error: 'Chunk index out of bounds.',
        });
        return;
      }

      if (!resolvedChunkPath.startsWith(baseTempDir + path.sep)) {
        res.status(400).json({
          code: 'INVALID_TEMP_PATH',
          error: 'Temporary chunk path failed directory confinement check.',
        });
        return;
      }

      const partPath = path.join(sessionDir, `part_${chunkIndex}`);
      await fs.promises.rename(resolvedChunkPath, partPath);

      res.status(200).json({
        uploadId,
        chunkIndex,
        receivedBytes: uploadedChunk.size,
      });
    } catch (err) {
      res.status(500).json({
        code: 'CHUNK_STORE_ERROR',
        error: err instanceof Error ? err.message : 'Failed to store upload chunk.',
      });
    } finally {
      await fs.promises.unlink(resolvedChunkPath).catch(() => {});
    }
  },
);

scansRouter.post('/scans/upload/:uploadId/complete', async (req: Request, res: Response) => {
  const config = getBackendConfig();
  const uploadId = req.params.uploadId?.trim() ?? '';
  const sessionDir = resolveChunkSessionDir(config.uploadTempDir, uploadId);

  if (!sessionDir || !fs.existsSync(path.join(sessionDir, 'meta.json'))) {
    res.status(404).json({
      code: 'UPLOAD_SESSION_NOT_FOUND',
      error: 'Upload session not found or already completed.',
    });
    return;
  }

  try {
    const meta = JSON.parse(
      await fs.promises.readFile(path.join(sessionDir, 'meta.json'), 'utf8'),
    ) as { fileName: string; totalSize: number; totalChunks: number };

    const assembledPath = path.join(sessionDir, 'assembled.apk');
    const writeStream = fs.createWriteStream(assembledPath);
    let assembledBytes = 0;

    try {
      for (let i = 0; i < meta.totalChunks; i++) {
        const partPath = path.join(sessionDir, `part_${i}`);
        if (!fs.existsSync(partPath)) {
          throw new ApkExtractionError(
            'INCOMPLETE_UPLOAD',
            `Missing uploaded chunk ${i + 1} of ${meta.totalChunks}.`,
            400,
          );
        }
        const partBuf = await fs.promises.readFile(partPath);
        assembledBytes += partBuf.length;
        if (assembledBytes > config.maxApkSizeBytes) {
          throw new ApkExtractionError(
            'FILE_TOO_LARGE',
            `Assembled APK exceeds the ${Math.round(
              config.maxApkSizeBytes / (1024 * 1024),
            )} MB maximum APK size limit.`,
            413,
          );
        }
        await new Promise<void>((resolve, reject) => {
          writeStream.write(partBuf, (err) => (err ? reject(err) : resolve()));
        });
      }
      await new Promise<void>((resolve, reject) => {
        writeStream.end((err?: Error | null) => (err ? reject(err) : resolve()));
      });
    } catch (assembleErr) {
      writeStream.destroy();
      throw assembleErr;
    }

    if (assembledBytes !== meta.totalSize) {
      throw new ApkExtractionError(
        'SIZE_MISMATCH',
        `Assembled byte count (${assembledBytes}) does not match declared file size (${meta.totalSize}).`,
        400,
      );
    }

    const extraction = await extractApkFromFile(assembledPath, {
      fileName: meta.fileName,
      maxFileSizeBytes: config.maxApkSizeBytes,
    });
    const summary = insertApkExtraction(extraction);
    await fs.promises.rm(sessionDir, { recursive: true, force: true }).catch(() => {});

    res.status(201).json({
      ...extraction,
      status: summary.status,
      created_at: summary.created_at,
    });
  } catch (err) {
    if (err instanceof ApkExtractionError) {
      res.status(err.statusCode).json({
        code: err.code,
        error: err.message,
      });
      return;
    }
    res.status(500).json({
      code: 'EXTRACTION_INTERNAL_ERROR',
      error: err instanceof Error ? err.message : 'Unexpected error extracting assembled APK.',
    });
  } finally {
    await fs.promises.rm(sessionDir, { recursive: true, force: true }).catch(() => {});
  }
});

scansRouter.post('/scans/:scanId/analyze', (req, res) => {
  const scanId = req.params.scanId?.trim() ?? '';
  if (!SCAN_ID_REGEX.test(scanId)) {
    res.status(400).json({ error: 'Invalid scan_id parameter.' });
    return;
  }

  try {
    const detail = getScanById(scanId);
    if (!detail) {
      res.status(404).json({ error: 'Scan record not found.' });
      return;
    }
    if (!detail.extraction) {
      res.status(422).json({
        error: 'Scan record does not contain valid extracted APK data to analyze.',
      });
      return;
    }

    const existing = getScanAnalysis(scanId);
    const dynamicAnalysis =
      existing?.dynamic_analysis ?? createUnavailableDynamicAnalysis();

    const staticAnalysis = runStaticAnalysis(detail.extraction);
    const normalizedEvidence = normalizeEvidence({
      extraction: detail.extraction,
      staticAnalysis,
      dynamicAnalysis,
    });

    const record: FullScanAnalysisRecord = upsertScanAnalysis({
      scan_id: scanId,
      analyzed: true,
      static_status: 'completed',
      dynamic_status: dynamicAnalysis.dynamic_analysis_status,
      static_analysis: staticAnalysis,
      dynamic_analysis: dynamicAnalysis,
      normalized_evidence: normalizedEvidence,
      updated_at: new Date().toISOString(),
    });

    res.status(200).json(record);
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Failed to run static analysis.',
    });
  }
});

scansRouter.post('/scans/:scanId/dynamic-report', (req, res) => {
  const scanId = req.params.scanId?.trim() ?? '';
  if (!SCAN_ID_REGEX.test(scanId)) {
    res.status(400).json({ error: 'Invalid scan_id parameter.' });
    return;
  }

  try {
    const detail = getScanById(scanId);
    if (!detail) {
      res.status(404).json({ error: 'Scan record not found.' });
      return;
    }
    if (!detail.extraction) {
      res.status(422).json({
        error: 'Scan record does not contain extracted APK data.',
      });
      return;
    }

    const dynamicAnalysis = importDynamicReport(req.body);
    const existing = getScanAnalysis(scanId);
    const staticAnalysis =
      existing?.static_analysis ?? runStaticAnalysis(detail.extraction);

    const normalizedEvidence = normalizeEvidence({
      extraction: detail.extraction,
      staticAnalysis,
      dynamicAnalysis,
    });

    const record: FullScanAnalysisRecord = upsertScanAnalysis({
      scan_id: scanId,
      analyzed: true,
      static_status: 'completed',
      dynamic_status: 'imported',
      static_analysis: staticAnalysis,
      dynamic_analysis: dynamicAnalysis,
      normalized_evidence: normalizedEvidence,
      updated_at: new Date().toISOString(),
    });

    res.status(200).json(record);
  } catch (err) {
    if (err instanceof DynamicReportValidationError) {
      res.status(err.statusCode).json({
        code: err.code,
        error: err.message,
      });
      return;
    }
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Failed to import dynamic report.',
    });
  }
});

scansRouter.get('/scans/:scanId/analysis', (req, res) => {
  const scanId = req.params.scanId?.trim() ?? '';
  if (!SCAN_ID_REGEX.test(scanId)) {
    res.status(400).json({ error: 'Invalid scan_id parameter.' });
    return;
  }

  try {
    const detail = getScanById(scanId);
    if (!detail) {
      res.status(404).json({ error: 'Scan record not found.' });
      return;
    }

    const stored = getScanAnalysis(scanId);
    if (stored) {
      const hydratedEvidence = getNormalizedEvidenceByScanId(scanId);
      res.status(200).json({
        ...stored,
        normalized_evidence: hydratedEvidence ?? stored.normalized_evidence,
      });
      return;
    }

    res.status(200).json({
      scan_id: scanId,
      analyzed: false,
      static_status: 'pending',
      dynamic_status: 'unavailable',
      static_analysis: null,
      dynamic_analysis: createUnavailableDynamicAnalysis(),
      normalized_evidence: null,
      updated_at: detail.created_at,
    } satisfies FullScanAnalysisRecord);
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Failed to fetch scan analysis.',
    });
  }
});

scansRouter.get('/scans/:scanId/evidence', (req, res) => {
  const scanId = req.params.scanId?.trim() ?? '';
  if (!SCAN_ID_REGEX.test(scanId)) {
    res.status(400).json({ error: 'Invalid scan_id parameter.' });
    return;
  }

  try {
    const detail = getScanById(scanId);
    if (!detail) {
      res.status(404).json({ error: 'Scan record not found.' });
      return;
    }
    const evidence = getNormalizedEvidenceByScanId(scanId);
    if (!evidence) {
      res.status(409).json({
        error: 'Scan has not been analyzed yet. Run POST /api/scans/:scanId/analyze first.',
      });
      return;
    }
    res.status(200).json(evidence);
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Failed to retrieve normalized evidence.',
    });
  }
});

scansRouter.get('/scans/:scanId/features', (req, res) => {
  const scanId = req.params.scanId?.trim() ?? '';
  if (!SCAN_ID_REGEX.test(scanId)) {
    res.status(400).json({ error: 'Invalid scan_id parameter.' });
    return;
  }

  try {
    const detail = getScanById(scanId);
    if (!detail) {
      res.status(404).json({ error: 'Scan record not found.' });
      return;
    }
    const evidence = getNormalizedEvidenceByScanId(scanId);
    if (!evidence) {
      res.status(409).json({
        error: 'Normalized evidence unavailable. Run POST /api/scans/:scanId/analyze first.',
      });
      return;
    }
    res.status(200).json(extractMlFeatureVector(evidence, detail.extraction));
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Failed to extract ML features.',
    });
  }
});

scansRouter.get('/scans/:scanId/rag-queries', (req, res) => {
  const scanId = req.params.scanId?.trim() ?? '';
  if (!SCAN_ID_REGEX.test(scanId)) {
    res.status(400).json({ error: 'Invalid scan_id parameter.' });
    return;
  }

  try {
    const detail = getScanById(scanId);
    if (!detail) {
      res.status(404).json({ error: 'Scan record not found.' });
      return;
    }
    const evidence = getNormalizedEvidenceByScanId(scanId);
    if (!evidence) {
      res.status(409).json({
        error: 'Normalized evidence unavailable. Run POST /api/scans/:scanId/analyze first.',
      });
      return;
    }
    res
      .status(200)
      .json(buildRagThreatQueries(evidence, { packageName: detail.package_name }));
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Failed to generate RAG queries.',
    });
  }
});

scansRouter.get('/ml/model', (_req, res) => {
  try {
    const status = getActiveModelRegistryStatus();
    res.status(200).json(status);
  } catch (err) {
    res.status(500).json({
      available: false,
      error: err instanceof Error ? err.message : 'Failed to inspect ML model registry.',
    });
  }
});

scansRouter.post('/scans/:scanId/predict', (req, res) => {
  const scanId = req.params.scanId?.trim() ?? '';
  if (!SCAN_ID_REGEX.test(scanId)) {
    res.status(400).json({ error: 'Invalid scan_id parameter.' });
    return;
  }

  try {
    const detail = getScanById(scanId);
    if (!detail) {
      res.status(404).json({ error: 'Scan record not found.' });
      return;
    }

    const evidence = getNormalizedEvidenceByScanId(scanId);
    if (!evidence) {
      res.status(409).json({
        code: 'ANALYSIS_REQUIRED',
        error: 'Normalized evidence unavailable. Run POST /api/scans/:scanId/analyze first.',
      });
      return;
    }

    const featureOutput = extractMlFeatureVector(evidence, detail.extraction);
    const result = runMlInferenceForScan({
      scanId,
      featureOutput,
    });

    res.status(200).json(result);
  } catch (err) {
    if (err instanceof ModelUnavailableError) {
      res.status(err.statusCode).json({
        code: err.code,
        error: err.message,
      });
      return;
    }
    if (err instanceof IncompatibleFeatureSchemaError) {
      res.status(err.statusCode).json({
        code: err.code,
        error: err.message,
      });
      return;
    }
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Failed to run Random Forest inference.',
    });
  }
});

scansRouter.get('/scans/:scanId/prediction', (req, res) => {
  const scanId = req.params.scanId?.trim() ?? '';
  if (!SCAN_ID_REGEX.test(scanId)) {
    res.status(400).json({ error: 'Invalid scan_id parameter.' });
    return;
  }

  try {
    const detail = getScanById(scanId);
    if (!detail) {
      res.status(404).json({ error: 'Scan record not found.' });
      return;
    }

    const prediction = getLatestMlPredictionByScanId(scanId);
    if (!prediction) {
      res.status(200).json({
        predicted: false,
        prediction: null,
      });
      return;
    }

    const modelStatus = getActiveModelRegistryStatus();
    res.status(200).json({
      predicted: true,
      prediction,
      model_summary: modelStatus.available ? modelStatus : null,
    });
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Failed to load persisted ML prediction.',
    });
  }
});
