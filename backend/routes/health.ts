import { Router } from 'express';
import { getApkAnalyzerStatus } from '../../apk_analyzer/index';
import { getDatabaseStatus } from '../../database/db';
import { getMlEngineStatus } from '../../ml_engine/index';
import { getRagEngineStatus } from '../../rag_engine/index';
import { getBackendConfig } from '../config';

export const healthRouter = Router();

healthRouter.get('/health', (_req, res) => {
  try {
    const config = getBackendConfig();
    const dbStatus = getDatabaseStatus();

    const modules = [
      {
        module: 'backend_api',
        stage: 'Stage 1',
        ready: true,
        mode: 'active' as const,
        summary: 'Express REST API, SQLite scan history store, and Vite frontend integration active.',
      },
      {
        module: 'database',
        stage: 'Stage 1',
        ready: dbStatus.connected,
        mode: 'active' as const,
        summary: `SQLite initialized (${dbStatus.scanCount} recorded scans).`,
      },
      getApkAnalyzerStatus(),
      getMlEngineStatus(),
      getRagEngineStatus(),
    ];

    res.status(200).json({
      status: 'ok',
      service: 'FraudLens API',
      currentStage: 5,
      timestamp: new Date().toISOString(),
      environment: {
        runtime: 'node-express-vite',
        nodeVersion: process.version,
        geminiApiKeyConfigured: config.geminiConfigured,
        maxApkSizeMb: Math.round(config.maxApkSizeBytes / (1024 * 1024)),
      },
      database: {
        connected: dbStatus.connected,
        engine: dbStatus.engine,
        scanCount: dbStatus.scanCount,
      },
      modules,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Health check failed';
    res.status(500).json({
      status: 'error',
      service: 'FraudLens API',
      error: message,
      timestamp: new Date().toISOString(),
    });
  }
});
