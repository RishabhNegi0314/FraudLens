import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import { createBackendApp } from './backend/app';
import { getBackendConfig } from './backend/config';
import { getDatabase } from './database/db';
import { bootstrapActiveModelOnStartup } from './ml_engine/index';

async function startServer(): Promise<void> {
  const config = getBackendConfig();

  // Initialize SQLite database on startup so schema is ready immediately
  getDatabase();

  // Verify or register trained Random Forest model in SQLite ml_models on startup
  const mlBoot = bootstrapActiveModelOnStartup();
  console.log(
    `[ML Registry] ${mlBoot.action}: ${mlBoot.summary.model_id} (${mlBoot.summary.model_version}, schema v${mlBoot.summary.feature_schema_version}, test F1=${(
      mlBoot.summary.evaluation_metrics.f1_score * 100
    ).toFixed(1)}%)`,
  );

  const app = createBackendApp();

  if (config.nodeEnv !== 'production') {
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: process.env.DISABLE_HMR !== 'true',
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  app.listen(config.port, '0.0.0.0', () => {
    console.log(`FraudLens unified server listening on http://0.0.0.0:${config.port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start FraudLens server:', err);
  process.exit(1);
});
