import path from 'node:path';

export interface BackendConfig {
  port: number;
  nodeEnv: string;
  maxApkSizeBytes: number;
  uploadTempDir: string;
  geminiConfigured: boolean;
}

export function getBackendConfig(): BackendConfig {
  const parsedPort = Number(process.env.PORT || 3000);
  const port = Number.isFinite(parsedPort) && parsedPort > 0 ? parsedPort : 3000;
  const geminiKey = (process.env.GEMINI_API_KEY || '').trim();
  const geminiConfigured =
    geminiKey.length > 0 && geminiKey !== 'MY_GEMINI_API_KEY';

  return {
    port,
    nodeEnv: process.env.NODE_ENV || 'development',
    maxApkSizeBytes: 50 * 1024 * 1024, // 50 MB max APK upload
    uploadTempDir: path.resolve(process.cwd(), 'backend', 'tmp_uploads'),
    geminiConfigured,
  };
}
