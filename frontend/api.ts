import type {
  ActiveMlModelResponse,
  ApkExtractionOutput,
  FullScanAnalysisRecord,
  GetScanPredictionResponse,
  HealthResponse,
  MlFeatureVectorOutput,
  RagQueryContextBundle,
  RunMlPredictionResponse,
  ScanListResponse,
  ScanRecordDetail,
} from './types';

export async function fetchHealth(): Promise<HealthResponse> {
  const response = await fetch('/api/health', {
    headers: { Accept: 'application/json' },
  });
  const data = (await response.json()) as HealthResponse;
  if (!response.ok) {
    throw new Error(data.error || `Health check returned HTTP ${response.status}`);
  }
  return data;
}

export async function fetchScans(limit = 50): Promise<ScanListResponse> {
  const response = await fetch(`/api/scans?limit=${encodeURIComponent(limit)}`, {
    headers: { Accept: 'application/json' },
  });
  const data = (await response.json()) as ScanListResponse & { error?: string };
  if (!response.ok) {
    throw new Error(data.error || `Scan history request failed with HTTP ${response.status}`);
  }
  return data;
}

export async function fetchScanDetail(scanId: string): Promise<ScanRecordDetail> {
  const response = await fetch(`/api/scans/${encodeURIComponent(scanId)}`, {
    headers: { Accept: 'application/json' },
  });
  const data = (await response.json()) as ScanRecordDetail & { error?: string };
  if (!response.ok) {
    throw new Error(data.error || `Unable to load scan detail (HTTP ${response.status})`);
  }
  return data;
}

export async function fetchScanAnalysis(scanId: string): Promise<FullScanAnalysisRecord> {
  const response = await fetch(`/api/scans/${encodeURIComponent(scanId)}/analysis`, {
    headers: { Accept: 'application/json' },
  });
  const data = (await response.json()) as FullScanAnalysisRecord & { error?: string };
  if (!response.ok) {
    throw new Error(data.error || `Failed to load analysis (HTTP ${response.status})`);
  }
  return data;
}

export async function runScanStaticAnalysis(scanId: string): Promise<FullScanAnalysisRecord> {
  const response = await fetch(`/api/scans/${encodeURIComponent(scanId)}/analyze`, {
    method: 'POST',
    headers: { Accept: 'application/json' },
  });
  const data = (await response.json()) as FullScanAnalysisRecord & { error?: string };
  if (!response.ok) {
    throw new Error(data.error || `Static analysis failed (HTTP ${response.status})`);
  }
  return data;
}

export async function importScanDynamicReport(
  scanId: string,
  payload: unknown,
): Promise<FullScanAnalysisRecord> {
  const response = await fetch(
    `/api/scans/${encodeURIComponent(scanId)}/dynamic-report`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(payload),
    },
  );
  const data = (await response.json()) as FullScanAnalysisRecord & { error?: string };
  if (!response.ok) {
    throw new Error(data.error || `Dynamic report import failed (HTTP ${response.status})`);
  }
  return data;
}

export async function fetchScanFeatures(scanId: string): Promise<MlFeatureVectorOutput> {
  const response = await fetch(`/api/scans/${encodeURIComponent(scanId)}/features`, {
    headers: { Accept: 'application/json' },
  });
  const data = (await response.json()) as MlFeatureVectorOutput & { error?: string };
  if (!response.ok) {
    throw new Error(data.error || `Failed to load ML feature vector (HTTP ${response.status})`);
  }
  return data;
}

export async function fetchScanRagQueries(scanId: string): Promise<RagQueryContextBundle> {
  const response = await fetch(`/api/scans/${encodeURIComponent(scanId)}/rag-queries`, {
    headers: { Accept: 'application/json' },
  });
  const data = (await response.json()) as RagQueryContextBundle & { error?: string };
  if (!response.ok) {
    throw new Error(data.error || `Failed to load RAG query context (HTTP ${response.status})`);
  }
  return data;
}

export async function fetchActiveMlModel(): Promise<ActiveMlModelResponse> {
  const response = await fetch('/api/ml/model', {
    headers: { Accept: 'application/json' },
  });
  const data = (await response.json()) as ActiveMlModelResponse & { error?: string };
  if (!response.ok) {
    throw new Error(data.error || `Failed to inspect ML model registry (HTTP ${response.status})`);
  }
  return data;
}

export async function fetchScanPrediction(scanId: string): Promise<GetScanPredictionResponse> {
  const response = await fetch(`/api/scans/${encodeURIComponent(scanId)}/prediction`, {
    headers: { Accept: 'application/json' },
  });
  const data = (await response.json()) as GetScanPredictionResponse & { error?: string };
  if (!response.ok) {
    throw new Error(data.error || `Failed to load ML prediction (HTTP ${response.status})`);
  }
  return data;
}

export async function runScanMlPrediction(scanId: string): Promise<RunMlPredictionResponse> {
  const response = await fetch(`/api/scans/${encodeURIComponent(scanId)}/predict`, {
    method: 'POST',
    headers: { Accept: 'application/json' },
  });
  const data = (await response.json()) as RunMlPredictionResponse & { error?: string };
  if (!response.ok) {
    throw new Error(data.error || `ML classification failed (HTTP ${response.status})`);
  }
  return data;
}

const CHUNK_THRESHOLD_BYTES = 8 * 1024 * 1024;

function uploadSingleMultipartApk(
  file: File,
  onProgress: (percent: number) => void,
): Promise<ApkExtractionOutput> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const formData = new FormData();
    formData.append('apk', file);

    xhr.open('POST', '/api/scans/upload', true);
    xhr.timeout = 120_000;

    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable && event.total > 0) {
        const pct = Math.min(100, Math.round((event.loaded / event.total) * 100));
        onProgress(pct);
      }
    };

    xhr.onload = () => {
      try {
        const parsed = JSON.parse(xhr.responseText || '{}') as ApkExtractionOutput & {
          error?: string;
        };
        if (xhr.status >= 200 && xhr.status < 300) {
          onProgress(100);
          resolve(parsed);
        } else {
          reject(new Error(parsed.error || `Upload failed with HTTP ${xhr.status}`));
        }
      } catch {
        reject(new Error(`Server returned invalid response (HTTP ${xhr.status}).`));
      }
    };

    xhr.ontimeout = () => {
      reject(new Error('Upload timed out while sending the APK to the analysis server.'));
    };

    xhr.onerror = () => {
      reject(
        new Error(
          typeof navigator !== 'undefined' && navigator.onLine === false
            ? 'Network error: browser is offline.'
            : 'Network connection interrupted while uploading the APK file. Verify the backend server is reachable.',
        ),
      );
    };

    xhr.send(formData);
  });
}

function uploadChunkWithProgress(
  uploadId: string,
  chunkIndex: number,
  blob: Blob,
  onChunkProgress: (loadedBytes: number) => void,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const formData = new FormData();
    formData.append('chunk', blob, `part_${chunkIndex}.bin`);

    xhr.open(
      'POST',
      `/api/scans/upload/${encodeURIComponent(uploadId)}/chunk/${chunkIndex}`,
      true,
    );
    xhr.timeout = 120_000;

    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable) {
        onChunkProgress(event.loaded);
      }
    };

    xhr.onload = () => {
      try {
        const parsed = JSON.parse(xhr.responseText || '{}') as { error?: string };
        if (xhr.status >= 200 && xhr.status < 300) {
          onChunkProgress(blob.size);
          resolve();
        } else {
          reject(new Error(parsed.error || `Chunk ${chunkIndex + 1} failed (HTTP ${xhr.status})`));
        }
      } catch {
        reject(new Error(`Chunk ${chunkIndex + 1} returned invalid response (HTTP ${xhr.status}).`));
      }
    };

    xhr.ontimeout = () => {
      reject(new Error(`Timed out uploading APK chunk ${chunkIndex + 1}.`));
    };

    xhr.onerror = () => {
      reject(
        new Error(`Network connection interrupted while uploading APK chunk ${chunkIndex + 1}.`),
      );
    };

    xhr.send(formData);
  });
}

export async function uploadApkWithProgress(
  file: File,
  onProgress: (percent: number) => void,
): Promise<ApkExtractionOutput> {
  if (file.size <= CHUNK_THRESHOLD_BYTES) {
    return uploadSingleMultipartApk(file, onProgress);
  }

  const chunkSize = CHUNK_THRESHOLD_BYTES;
  const totalChunks = Math.ceil(file.size / chunkSize);

  const initRes = await fetch('/api/scans/upload/init', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify({
      fileName: file.name,
      totalSize: file.size,
      totalChunks,
    }),
  });

  const initData = (await initRes.json().catch(() => ({}))) as {
    uploadId?: string;
    error?: string;
  };

  if (!initRes.ok || !initData.uploadId) {
    throw new Error(initData.error || `Unable to initialize APK upload (HTTP ${initRes.status}).`);
  }

  let uploadedBaseBytes = 0;
  for (let i = 0; i < totalChunks; i++) {
    const start = i * chunkSize;
    const end = Math.min(file.size, start + chunkSize);
    const slice = file.slice(start, end);

    await uploadChunkWithProgress(initData.uploadId, i, slice, (loaded) => {
      const pct = Math.min(
        98,
        Math.round(((uploadedBaseBytes + loaded) / file.size) * 100),
      );
      onProgress(pct);
    });
    uploadedBaseBytes += slice.size;
  }

  const completeRes = await fetch(
    `/api/scans/upload/${encodeURIComponent(initData.uploadId)}/complete`,
    {
      method: 'POST',
      headers: { Accept: 'application/json' },
    },
  );
  const completeData = (await completeRes.json().catch(() => ({}))) as ApkExtractionOutput & {
    error?: string;
  };
  if (!completeRes.ok) {
    throw new Error(
      completeData.error || `APK extraction failed after upload (HTTP ${completeRes.status}).`,
    );
  }

  onProgress(100);
  return completeData;
}
