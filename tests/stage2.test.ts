import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import type { AddressInfo } from 'node:net';
import {
  ApkExtractionError,
  extractApkFromBuffer,
} from '../apk_analyzer/extractor';
import { createBackendApp } from '../backend/app';
import { closeDatabase, getDatabaseStatus, getScanById, listScans } from '../database/db';
import {
  buildBinaryAxmlManifest,
  buildDexBuffer,
  buildSampleValidApk,
  buildZipBuffer,
} from './fixtures/apkBuilder';

test('Stage 2: Valid APK extracts manifest, permissions, components, DEX, certs, native libs, and assets', () => {
  const apkBuffer = buildSampleValidApk({ includeCert: true, multiDex: false });
  const expectedHash = crypto.createHash('sha256').update(apkBuffer).digest('hex');

  const result = extractApkFromBuffer(apkBuffer, { fileName: 'sample_valid.apk' });

  assert.equal(result.file_name, 'sample_valid.apk');
  assert.equal(result.sha256, expectedHash);
  assert.equal(result.file_size, apkBuffer.length);
  assert.equal(result.package_name, 'com.fraudlens.sample');
  assert.equal(result.version_name, '2.4.1');
  assert.equal(result.version_code, '241');
  assert.equal(result.min_sdk, 23);
  assert.equal(result.target_sdk, 34);

  assert.deepEqual(result.permissions, [
    'android.permission.INTERNET',
    'android.permission.READ_SMS',
  ]);
  assert.deepEqual(result.permission_declarations, ['com.fraudlens.sample.CUSTOM_PERM']);
  assert.deepEqual(result.activities, ['com.fraudlens.sample.MainActivity']);
  assert.deepEqual(result.services, ['com.fraudlens.sample.SyncService']);
  assert.deepEqual(result.receivers, ['com.fraudlens.sample.SmsReceiver']);
  assert.deepEqual(result.providers, ['com.fraudlens.sample.DataProvider']);
  assert.equal(result.exported_components.length, 2);

  assert.equal(result.dex_files.length, 1);
  assert.equal(result.dex_files[0].file_name, 'classes.dex');
  assert.equal(result.dex_files[0].valid_header, true);
  assert.equal(result.api_indicators.some((a) => a.category === 'sms'), true);
  assert.equal(result.api_indicators.some((a) => a.category === 'reflection'), true);
  assert.equal(
    result.urls.some(
      (u) =>
        u.url === 'https://api.example-telemetry.org/collect' &&
        u.source === 'classes.dex',
    ),
    true,
  );
  // Standard Android XML schema URLs should be filtered out
  assert.equal(
    result.urls.some((u) => u.domain === 'schemas.android.com'),
    false,
  );

  assert.equal(result.certificate_info.has_v1_jar_signature, true);
  assert.equal(result.certificate_info.cryptographic_verification_performed, false);
  assert.equal(
    result.certificate_info.verification_status,
    'metadata_inspected_not_cryptographically_verified',
  );
  assert.equal(
    result.certificate_info.certificates[0].subject_hints.includes('FraudLens Test Signer'),
    true,
  );
  assert.deepEqual(result.native_libraries, ['lib/arm64-v8a/libcrypto_bridge.so']);
  assert.deepEqual(result.assets, ['assets/config.json']);
});

test('Stage 2: Multiple DEX files preserve source attribution per DEX file', () => {
  const apkBuffer = buildSampleValidApk({ includeCert: true, multiDex: true });
  const result = extractApkFromBuffer(apkBuffer, { fileName: 'multidex.apk' });

  assert.equal(result.dex_files.length, 2);
  assert.deepEqual(
    result.dex_files.map((d) => d.file_name),
    ['classes.dex', 'classes2.dex'],
  );
  assert.equal(
    result.api_indicators.some(
      (a) => a.category === 'dynamic_code_loading' && a.source === 'classes2.dex',
    ),
    true,
  );
  assert.equal(
    result.api_indicators.some(
      (a) => a.category === 'accessibility' && a.source === 'classes2.dex',
    ),
    true,
  );
  assert.equal(
    result.urls.some(
      (u) => u.domain === '198.51.100.42' && u.source === 'classes2.dex',
    ),
    true,
  );
});

test('Stage 2: Missing optional certificate metadata is reported honestly without failing extraction', () => {
  const apkBuffer = buildSampleValidApk({ includeCert: false });
  const result = extractApkFromBuffer(apkBuffer, { fileName: 'unsigned.apk' });

  assert.equal(result.certificate_info.has_v1_jar_signature, false);
  assert.equal(result.certificate_info.has_apk_signing_block_v2_plus, false);
  assert.equal(
    result.certificate_info.verification_status,
    'no_signing_metadata_found',
  );
  assert.equal(result.extraction_status, 'completed_with_warnings');
});

test('Stage 2: Rejects invalid extension, non-ZIP renamed to .apk, and corrupted ZIP', () => {
  const validApk = buildSampleValidApk();

  assert.throws(
    () => extractApkFromBuffer(validApk, { fileName: 'not_an_apk.zip' }),
    (err: unknown) => err instanceof ApkExtractionError && err.code === 'INVALID_EXTENSION',
  );

  assert.throws(
    () => extractApkFromBuffer(Buffer.from('plain text masquerading as apk'), { fileName: 'fake.apk' }),
    (err: unknown) => err instanceof ApkExtractionError && err.code === 'INVALID_ZIP',
  );

  const truncatedZip = validApk.subarray(0, Math.floor(validApk.length / 2));
  assert.throws(
    () => extractApkFromBuffer(truncatedZip, { fileName: 'corrupt.apk' }),
    (err: unknown) => err instanceof ApkExtractionError && err.code === 'CORRUPTED_ZIP',
  );
});

test('Stage 2: Rejects missing AndroidManifest.xml and malformed binary manifest', () => {
  const missingManifestZip = buildZipBuffer([
    { name: 'classes.dex', data: buildDexBuffer(['test']) },
  ]);
  assert.throws(
    () => extractApkFromBuffer(missingManifestZip, { fileName: 'no_manifest.apk' }),
    (err: unknown) => err instanceof ApkExtractionError && err.code === 'MISSING_MANIFEST',
  );

  const malformedManifestZip = buildZipBuffer([
    { name: 'AndroidManifest.xml', data: Buffer.from('<manifest>plain text xml not axml</manifest>') },
  ]);
  assert.throws(
    () => extractApkFromBuffer(malformedManifestZip, { fileName: 'bad_axml.apk' }),
    (err: unknown) => err instanceof ApkExtractionError && err.code === 'MALFORMED_MANIFEST',
  );
});

test('Stage 2: Protects against path traversal, oversized files, and ZIP bombs', () => {
  const traversalZip = buildZipBuffer([
    { name: '../../etc/passwd', data: Buffer.from('root:x:0:0') },
    {
      name: 'AndroidManifest.xml',
      data: buildBinaryAxmlManifest({ name: 'manifest', attrs: [{ name: 'package', type: 'string', value: 'com.evil' }] }),
    },
  ]);
  assert.throws(
    () => extractApkFromBuffer(traversalZip, { fileName: 'traversal.apk' }),
    (err: unknown) => err instanceof ApkExtractionError && err.code === 'PATH_TRAVERSAL',
  );

  const validApk = buildSampleValidApk();
  assert.throws(
    () => extractApkFromBuffer(validApk, { fileName: 'oversized.apk', maxFileSizeBytes: 100 }),
    (err: unknown) => err instanceof ApkExtractionError && err.code === 'FILE_TOO_LARGE',
  );

  // Lying ZIP header claiming uncompressed size is 512 bytes when payload actually inflates to 20 MB
  const bigZeros = Buffer.alloc(20 * 1024 * 1024);
  const inflatedBombZip = buildZipBuffer([
    {
      name: 'AndroidManifest.xml',
      data: bigZeros,
      compress: true,
      overrideUncompressedSize: 512,
      overrideCompressedSize: zlib.deflateRawSync(bigZeros).length,
    },
  ]);
  assert.throws(
    () => extractApkFromBuffer(inflatedBombZip, { fileName: 'bomb.apk' }),
    (err: unknown) => err instanceof ApkExtractionError && err.code === 'ZIP_BOMB',
  );
});

test('Stage 2: Upload endpoint integration, SQLite persistence, failed upload isolation, and temp cleanup', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fraudlens-stage2-api-'));
  process.env.FRAUDLENS_DB_PATH = path.join(tmpDir, 'stage2.db');

  const app = createBackendApp();
  const server = app.listen(0, '127.0.0.1');

  try {
    await new Promise<void>((resolve) => server.once('listening', () => resolve()));
    const { port } = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${port}`;

    // 1. Failed upload must NOT persist a misleading scan record
    const invalidForm = new FormData();
    invalidForm.append(
      'apk',
      new Blob([Buffer.from('not a zip')], { type: 'application/octet-stream' }),
      'broken.apk',
    );
    const badRes = await fetch(`${baseUrl}/api/scans/upload`, {
      method: 'POST',
      body: invalidForm,
    });
    assert.equal(badRes.status, 400);
    assert.equal(getDatabaseStatus().scanCount, 0);

    // 2. Valid multipart APK upload persists and returns complete Stage 2 JSON
    const sampleApk = buildSampleValidApk({ includeCert: true, multiDex: true });
    const validForm = new FormData();
    validForm.append(
      'apk',
      new Blob([new Uint8Array(sampleApk)], { type: 'application/vnd.android.package-archive' }),
      'demo_wallet.apk',
    );
    const okRes = await fetch(`${baseUrl}/api/scans/upload`, {
      method: 'POST',
      body: validForm,
    });
    assert.equal(okRes.status, 201);
    const body = (await okRes.json()) as {
      scan_id: string;
      file_name: string;
      package_name: string;
      dex_files: unknown[];
    };
    assert.equal(body.file_name, 'demo_wallet.apk');
    assert.equal(body.package_name, 'com.fraudlens.sample');
    assert.equal(body.dex_files.length, 2);

    // 3. Verify SQLite persistence and GET /api/scans + GET /api/scans/:scanId
    assert.equal(getDatabaseStatus().scanCount, 1);
    const scansList = listScans();
    assert.equal(scansList.length, 1);
    assert.equal(scansList[0].scan_id, body.scan_id);

    const detailFromDb = getScanById(body.scan_id);
    assert.ok(detailFromDb?.extraction);
    assert.equal(detailFromDb.extraction.package_name, 'com.fraudlens.sample');

    const detailRes = await fetch(`${baseUrl}/api/scans/${body.scan_id}`);
    assert.equal(detailRes.status, 200);
    const detailBody = (await detailRes.json()) as { scan_id: string; extraction: { package_name: string } };
    assert.equal(detailBody.scan_id, body.scan_id);
    assert.equal(detailBody.extraction.package_name, 'com.fraudlens.sample');

    // 4. Verify temp upload directory has no leftover uploaded files
    const tmpUploadDir = path.resolve(process.cwd(), 'backend', 'tmp_uploads');
    const leftoverFiles = fs.existsSync(tmpUploadDir) ? fs.readdirSync(tmpUploadDir) : [];
    assert.equal(leftoverFiles.length, 0);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    closeDatabase();
    delete process.env.FRAUDLENS_DB_PATH;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Stage 2 Audit: URL truncation emits warning, cleans JSON delimiters, and exported_components are deduplicated', () => {
  const manifestWithDupComponent = buildBinaryAxmlManifest({
    name: 'manifest',
    attrs: [{ name: 'package', type: 'string', value: 'com.audit.test' }],
    children: [
      {
        name: 'application',
        children: [
          {
            name: 'activity',
            attrs: [
              { name: 'name', resourceId: 0x01010003, type: 'string', value: '.MainActivity' },
              { name: 'exported', resourceId: 0x01010010, type: 'bool', value: true },
            ],
          },
          {
            name: 'activity',
            attrs: [
              { name: 'name', resourceId: 0x01010003, type: 'string', value: '.MainActivity' },
              { name: 'exported', resourceId: 0x01010010, type: 'bool', value: true },
            ],
          },
        ],
      },
    ],
  });

  const manyUrls = Array.from({ length: 205 }, (_, i) => `https://cdn${i}.example.org/item]}`);
  const dex = buildDexBuffer(manyUrls);

  const apk = buildZipBuffer([
    { name: 'AndroidManifest.xml', data: manifestWithDupComponent },
    { name: 'classes.dex', data: dex },
  ]);

  const result = extractApkFromBuffer(apk, { fileName: 'audit_cap.apk' });

  assert.equal(result.activities.length, 1);
  assert.equal(result.exported_components.length, 1);
  assert.equal(result.urls.length, 200);
  assert.equal(result.urls[0].url, 'https://cdn0.example.org/item');
  assert.equal(
    result.extraction_warnings.some((w) =>
      w.includes('URL extraction capped at 200 entries (5 additional unique DEX URL occurrences omitted).'),
    ),
    true,
  );
});

test('Stage 2: Chunked APK upload pipeline assembles parts, enforces 50 MB limit, extracts manifest, and cleans temp dir', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fraudlens-stage2-chunk-'));
  process.env.FRAUDLENS_DB_PATH = path.join(tmpDir, 'chunk_test.db');

  const app = createBackendApp();
  const server = app.listen(0, '127.0.0.1');

  try {
    await new Promise<void>((resolve) => server.once('listening', () => resolve()));
    const { port } = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${port}`;

    // Oversized init (> 50 MB) is rejected immediately with 413
    const overRes = await fetch(`${baseUrl}/api/scans/upload/init`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fileName: 'oversized.apk',
        totalSize: 51 * 1024 * 1024,
        totalChunks: 7,
      }),
    });
    assert.equal(overRes.status, 413);

    // Split a valid APK into 3 chunks and upload via init -> chunk -> complete
    const apk = buildSampleValidApk({ includeCert: true, multiDex: true });
    const partSize = Math.ceil(apk.length / 3);
    const parts = [
      apk.subarray(0, partSize),
      apk.subarray(partSize, partSize * 2),
      apk.subarray(partSize * 2),
    ];

    const initRes = await fetch(`${baseUrl}/api/scans/upload/init`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fileName: 'chunked_wallet.apk',
        totalSize: apk.length,
        totalChunks: parts.length,
      }),
    });
    assert.equal(initRes.status, 200);
    const { uploadId } = (await initRes.json()) as { uploadId: string };
    assert.ok(uploadId);

    for (let i = 0; i < parts.length; i++) {
      const form = new FormData();
      form.append('chunk', new Blob([new Uint8Array(parts[i])]), `part_${i}.bin`);
      const chunkRes = await fetch(`${baseUrl}/api/scans/upload/${uploadId}/chunk/${i}`, {
        method: 'POST',
        body: form,
      });
      assert.equal(chunkRes.status, 200);
    }

    const completeRes = await fetch(`${baseUrl}/api/scans/upload/${uploadId}/complete`, {
      method: 'POST',
    });
    assert.equal(completeRes.status, 201);
    const completed = (await completeRes.json()) as {
      scan_id: string;
      file_name: string;
      package_name: string;
      file_size: number;
    };
    assert.equal(completed.file_name, 'chunked_wallet.apk');
    assert.equal(completed.package_name, 'com.fraudlens.sample');
    assert.equal(completed.file_size, apk.length);

    const tmpUploadDir = path.resolve(process.cwd(), 'backend', 'tmp_uploads');
    const leftoverFiles = fs.existsSync(tmpUploadDir) ? fs.readdirSync(tmpUploadDir) : [];
    assert.equal(leftoverFiles.length, 0);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    closeDatabase();
    delete process.env.FRAUDLENS_DB_PATH;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

