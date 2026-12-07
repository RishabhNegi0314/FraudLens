import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { createBackendApp } from '../backend/app';
import { closeDatabase, getDatabaseStatus, listScans } from '../database/db';
import { getApkAnalyzerStatus } from '../apk_analyzer/index';
import { getMlEngineStatus } from '../ml_engine/index';
import { getRagEngineStatus } from '../rag_engine/index';

test('Stage 1: SQLite database initializes empty with zero fake scans', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fraudlens-stage1-'));
  const dbPath = path.join(tmpDir, 'test.db');
  process.env.FRAUDLENS_DB_PATH = dbPath;

  try {
    const status = getDatabaseStatus();
    assert.equal(status.connected, true);
    assert.equal(status.engine, 'sqlite');
    assert.equal(status.scanCount, 0);

    const scans = listScans();
    assert.deepEqual(scans, []);
  } finally {
    closeDatabase();
    delete process.env.FRAUDLENS_DB_PATH;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Stage 1: Subsystem readiness reports APK analyzer and ML active while RAG remains pending', () => {
  assert.equal(getApkAnalyzerStatus().ready, true);
  assert.equal(getMlEngineStatus().ready, true);
  assert.equal(getRagEngineStatus().ready, false);
});

test('Stage 1: Express API health, scans, missing-file validation, and 404 routes respond accurately', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fraudlens-api-'));
  process.env.FRAUDLENS_DB_PATH = path.join(tmpDir, 'api-test.db');

  const app = createBackendApp();
  const server = app.listen(0, '127.0.0.1');

  try {
    await new Promise<void>((resolve) => server.once('listening', () => resolve()));
    const { port } = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${port}`;

    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const healthBody = (await healthRes.json()) as {
      status: string;
      service: string;
      currentStage: number;
      database: { connected: boolean; scanCount: number };
      modules: Array<{ module: string; ready: boolean }>;
    };
    assert.equal(healthBody.status, 'ok');
    assert.equal(healthBody.service, 'FraudLens API');
    assert.equal(healthBody.currentStage >= 1, true);
    assert.equal(healthBody.database.connected, true);
    assert.equal(healthBody.database.scanCount, 0);
    assert.equal(healthBody.modules.length >= 5, true);

    const scansRes = await fetch(`${baseUrl}/api/scans`);
    assert.equal(scansRes.status, 200);
    const scansBody = (await scansRes.json()) as { scans: unknown[]; total: number };
    assert.deepEqual(scansBody.scans, []);
    assert.equal(scansBody.total, 0);

    const uploadRes = await fetch(`${baseUrl}/api/scans/upload`, {
      method: 'POST',
    });
    assert.equal(uploadRes.status, 400);

    const missingRes = await fetch(`${baseUrl}/api/does-not-exist`);
    assert.equal(missingRes.status, 404);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    closeDatabase();
    delete process.env.FRAUDLENS_DB_PATH;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
