import express from 'express';
import { healthRouter } from './routes/health';
import { scansRouter } from './routes/scans';

export function createBackendApp(): express.Express {
  const app = express();

  app.disable('x-powered-by');
  app.use(express.json({ limit: '2mb' }));

  app.use('/api', healthRouter);
  app.use('/api', scansRouter);

  app.use('/api', (_req, res) => {
    res.status(404).json({
      error: 'API endpoint not found',
    });
  });

  return app;
}
