import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import {
  analyzeComponentExposure,
  analyzeObfuscationAndLoading,
  analyzeSensitiveApis,
  analyzeUrlsAndDomains,
  classifyPermissions,
  createUnavailableDynamicAnalysis,
  DynamicReportValidationError,
  extractApkFromBuffer,
  importDynamicReport,
  runStaticAnalysis,
} from '../apk_analyzer/index';
import { createBackendApp } from '../backend/app';
import { normalizeEvidence } from '../backend/evidenceNormalizer';
import {
  closeDatabase,
  getScanAnalysis,
  getScanById,
} from '../database/db';
import {
  buildBinaryAxmlManifest,
  buildDexBuffer,
  buildSampleValidApk,
  buildZipBuffer,
} from './fixtures/apkBuilder';

test('Stage 3: Permission Analyzer classifies normal vs dangerous permissions and avoids single-permission false positives', () => {
  const normalOnly = classifyPermissions([
    'android.permission.INTERNET',
    'android.permission.ACCESS_NETWORK_STATE',
  ]);
  assert.equal(normalOnly.intelligence.total_requested, 2);
  assert.equal(normalOnly.intelligence.counts_by_level.normal, 2);
  assert.equal(normalOnly.intelligence.counts_by_level.dangerous, 0);
  assert.equal(normalOnly.intelligence.suspicious_combinations.length, 0);
  assert.equal(normalOnly.findings.length, 0);

  // Single dangerous permission alone must NOT flag malware or emit high-severity suspicion
  const singleDangerous = classifyPermissions(['android.permission.CAMERA']);
  assert.equal(singleDangerous.intelligence.counts_by_level.dangerous, 1);
  assert.equal(
    singleDangerous.intelligence.classified_permissions[0].grant_status,
    'requested_in_manifest_not_runtime_verified',
  );
  assert.equal(singleDangerous.intelligence.suspicious_combinations.length, 0);
  assert.equal(
    singleDangerous.findings.some((f) => f.severity === 'high' || f.severity === 'critical'),
    false,
  );
  assert.match(singleDangerous.findings[0].description, /does not indicate malware/i);

  // Suspicious permission combinations (SMS + Network and Accessibility + Overlay)
  const riskyCombos = classifyPermissions([
    'android.permission.INTERNET',
    'android.permission.READ_SMS',
    'android.permission.RECEIVE_SMS',
    'android.permission.BIND_ACCESSIBILITY_SERVICE',
    'android.permission.SYSTEM_ALERT_WINDOW',
    'android.permission.RECORD_AUDIO',
  ]);
  assert.equal(riskyCombos.intelligence.counts_by_level.dangerous, 3);
  assert.equal(riskyCombos.intelligence.counts_by_level.signature_or_special, 2);
  assert.equal(
    riskyCombos.intelligence.suspicious_combinations.some(
      (c) => c.combination_id === 'perm_combo_sms_network',
    ),
    true,
  );
  assert.equal(
    riskyCombos.intelligence.suspicious_combinations.some(
      (c) => c.combination_id === 'perm_combo_accessibility_control',
    ),
    true,
  );
});

test('Stage 3: Sensitive API Analyzer detects all sensitive categories with exact DEX source attribution', () => {
  const dex1 = buildDexBuffer([
    'Landroid/telephony/SmsManager;',
    'Landroid/telephony/TelephonyManager;',
    'Ljava/net/HttpURLConnection;',
    'Ljavax/crypto/Cipher;',
    'Landroid/webkit/WebView;',
    'addJavascriptInterface',
  ]);
  const dex2 = buildDexBuffer([
    'Landroid/accessibilityservice/AccessibilityService;',
    'Ldalvik/system/DexClassLoader;',
    'Ljava/lang/reflect/Method;',
    'Ljava/lang/Runtime;->exec',
    'Landroid/os/Environment;->getExternalStorageDirectory',
  ]);

  const manifest = buildBinaryAxmlManifest({
    name: 'manifest',
    attrs: [{ name: 'package', type: 'string', value: 'com.stage3.apicheck' }],
    children: [{ name: 'application' }],
  });

  const apk = buildZipBuffer([
    { name: 'AndroidManifest.xml', data: manifest },
    { name: 'classes.dex', data: dex1 },
    { name: 'classes2.dex', data: dex2 },
  ]);

  const extraction = extractApkFromBuffer(apk, { fileName: 'api_check.apk' });
  const apiAnalysis = analyzeSensitiveApis(extraction.api_indicators);

  for (const cat of [
    'sms',
    'telephony',
    'network',
    'crypto',
    'webview',
    'accessibility',
    'dynamic_code_loading',
    'reflection',
    'execution',
    'file_system',
  ]) {
    assert.equal(
      apiAnalysis.result.categories_detected.includes(cat),
      true,
      `Expected category ${cat} to be detected`,
    );
  }

  assert.equal(
    apiAnalysis.result.items.some(
      (i) => i.category === 'webview' && i.source === 'classes.dex',
    ),
    true,
  );
  assert.equal(
    apiAnalysis.result.items.some(
      (i) => i.category === 'file_system' && i.source === 'classes2.dex',
    ),
    true,
  );
});

test('Stage 3: Component Exposure Analyzer inspects exported IPC surfaces and deduplicates repeated entries', () => {
  const manifest = buildBinaryAxmlManifest({
    name: 'manifest',
    attrs: [{ name: 'package', type: 'string', value: 'com.stage3.components' }],
    children: [
      {
        name: 'application',
        children: [
          {
            name: 'activity',
            attrs: [
              { name: 'name', resourceId: 0x01010003, type: 'string', value: '.MainActivity' },
            ],
            children: [{ name: 'intent-filter' }],
          },
          {
            name: 'service',
            attrs: [
              { name: 'name', resourceId: 0x01010003, type: 'string', value: '.ExposedService' },
              { name: 'exported', resourceId: 0x01010010, type: 'bool', value: true },
            ],
          },
          {
            name: 'receiver',
            attrs: [
              { name: 'name', resourceId: 0x01010003, type: 'string', value: '.ProtectedReceiver' },
              { name: 'exported', resourceId: 0x01010010, type: 'bool', value: true },
              { name: 'permission', resourceId: 0x01010006, type: 'string', value: 'com.stage3.PERM' },
            ],
          },
          {
            name: 'provider',
            attrs: [
              { name: 'name', resourceId: 0x01010003, type: 'string', value: '.ExposedProvider' },
              { name: 'exported', resourceId: 0x01010010, type: 'bool', value: true },
            ],
          },
        ],
      },
    ],
  });

  const extraction = extractApkFromBuffer(
    buildZipBuffer([
      { name: 'AndroidManifest.xml', data: manifest },
      { name: 'classes.dex', data: buildDexBuffer(['init']) },
    ]),
    { fileName: 'components.apk' },
  );

  // Simulate duplicate exported_components entry passed to analyzer
  extraction.exported_components.push({ ...extraction.exported_components[1] });

  const componentRes = analyzeComponentExposure(extraction);
  assert.equal(componentRes.result.exported_count, 4);
  assert.equal(componentRes.result.unprotected_exported_count, 3); // activity + service + provider
  assert.equal(
    componentRes.findings.some((f) => f.finding_id === 'component-unprotected-exported-ipc'),
    true,
  );
  const protectedEntry = componentRes.result.exported_entries.find(
    (e) => e.name === 'com.stage3.components.ProtectedReceiver',
  );
  assert.equal(protectedEntry?.protected_by_permission, 'com.stage3.PERM');
  assert.equal(protectedEntry?.severity, 'low');
});

test('Stage 3: URL & Domain Analyzer flags IP literals, cleartext HTTP, payload paths, and .onion indicators without fabricating threat intel', () => {
  const urlAnalysis = analyzeUrlsAndDomains(
    [
      { url: 'http://198.51.100.42:8080/payload.apk', domain: '198.51.100.42', source: 'classes2.dex' },
      { url: 'http://cdn.example.org/banner.png', domain: 'cdn.example.org', source: 'classes.dex' },
      { url: 'https://api.legit-service.com/v1/profile', domain: 'api.legit-service.com', source: 'classes.dex' },
    ],
    [{ value: 'http://hiddenservice1234.onion/gate', reason: 'onion', source: 'classes2.dex' }],
  );

  assert.equal(urlAnalysis.result.total_urls, 3);
  assert.equal(urlAnalysis.result.ip_literal_count, 1);
  assert.equal(urlAnalysis.result.cleartext_http_count, 2);
  assert.equal(urlAnalysis.result.threat_intel_matches, 0);

  const ipEntry = urlAnalysis.result.urls.find((u) => u.is_ip_literal);
  assert.ok(ipEntry);
  assert.equal(ipEntry.epistemic_status, 'heuristic_suspicion');
  assert.equal(ipEntry.heuristic_flags.includes('executable_or_binary_payload_path'), true);
  assert.equal(ipEntry.heuristic_flags.includes('non_standard_port_8080'), true);
  assert.equal(
    urlAnalysis.findings.some((f) => f.finding_id === 'url-onion-strings'),
    true,
  );
});

test('Stage 3: Obfuscation & Dynamic Loading Analyzer detects reflection, DexClassLoader, and keeps benign disclaimer', () => {
  const apk = buildSampleValidApk({ includeCert: true, multiDex: true });
  const extraction = extractApkFromBuffer(apk, { fileName: 'obf_sample.apk' });
  const obf = analyzeObfuscationAndLoading(extraction);

  assert.equal(obf.result.reflection_detected, true);
  assert.equal(obf.result.dynamic_code_loading_detected, true);
  assert.equal(obf.result.native_libraries_count, 1);
  assert.match(obf.result.assessment_note, /never treated as proof of malware/i);
  assert.equal(
    obf.findings.some((f) => f.finding_id === 'obf-dynamic-code-loading'),
    true,
  );
  assert.equal(
    obf.findings.some((f) => f.finding_id === 'obf-java-reflection'),
    true,
  );
});

test('Stage 3: Dynamic Report Importer parses valid sandbox JSON, rejects malformed reports, and preserves unavailable state when absent', () => {
  const unavailable = createUnavailableDynamicAnalysis();
  assert.equal(unavailable.dynamic_analysis_status, 'unavailable');
  assert.equal(unavailable.observations.length, 0);

  const validImported = importDynamicReport({
    source_tool: 'mobsf_dynamic',
    captured_at: '2026-12-06T08:15:00Z',
    network_requests: [
      {
        url: 'http://203.0.113.55/dropper.dex',
        description: 'Outbound cleartext connection to raw IP endpoint',
        timestamp: '2026-12-06T08:15:10Z',
      },
    ],
    dns_queries: [{ domain: 'telemetry.example.org' }],
    file_activity: ['/data/data/com.fraudlens.sample/files/cache.dex'],
    process_activity: [{ command: 'su -c id', observation_origin: 'directly_observed' }],
    sms_call_activity: [{ action: 'SmsManager.sendTextMessage', severity: 'critical' }],
    accessibility_activity: [{ event: 'TYPE_WINDOW_CONTENT_CHANGED' }],
  });

  assert.equal(validImported.dynamic_analysis_status, 'imported');
  assert.equal(validImported.source_tool, 'mobsf_dynamic');
  assert.equal(validImported.observations.length, 6);
  assert.equal(validImported.counts_by_category.network, 1);
  assert.equal(validImported.counts_by_category.sms_call, 1);
  assert.equal(validImported.observations[0].observation_origin, 'imported');
  assert.equal(validImported.observations[3].observation_origin, 'directly_observed');
  assert.equal(validImported.observations[0].timestamp, '2026-12-06T08:15:10.000Z');
  assert.equal(validImported.findings[0].epistemic_status, 'observed_behaviour');

  assert.throws(
    () => importDynamicReport('not an object'),
    (err: unknown) => err instanceof DynamicReportValidationError && err.code === 'INVALID_DYNAMIC_REPORT',
  );
  assert.throws(
    () => importDynamicReport({ network_requests: 'invalid-string' }),
    (err: unknown) => err instanceof DynamicReportValidationError && err.code === 'MALFORMED_DYNAMIC_SECTION',
  );
  assert.throws(
    () => importDynamicReport({ network_requests: [42] }),
    (err: unknown) => err instanceof DynamicReportValidationError && err.code === 'MALFORMED_DYNAMIC_ENTRY',
  );
  assert.throws(
    () => importDynamicReport({ unrelated_field: [] }),
    (err: unknown) => err instanceof DynamicReportValidationError && err.code === 'UNRECOGNIZED_DYNAMIC_REPORT',
  );
});

test('Stage 3: Evidence Normalizer deduplicates identical findings while preserving sources, severity, and limitations', () => {
  const apk = buildSampleValidApk({ includeCert: true, multiDex: true });
  const extraction = extractApkFromBuffer(apk, { fileName: 'norm.apk' });
  const staticResult = runStaticAnalysis(extraction);

  // Inject an exact duplicate static finding (same source & evidence) to verify deterministic deduplication
  const duplicatedFinding = {
    ...staticResult.findings[0],
  };
  staticResult.findings.push(duplicatedFinding);

  const dynamicResult = importDynamicReport({
    source_tool: 'sandbox_runner',
    network_requests: [
      { url: 'https://api.example-telemetry.org/collect', timestamp: '2026-12-06T09:00:00Z' },
      { url: 'https://api.example-telemetry.org/collect', timestamp: '2026-12-06T09:00:00Z' },
    ],
  });

  const normalized = normalizeEvidence({
    extraction,
    staticAnalysis: staticResult,
    dynamicAnalysis: dynamicResult,
  });

  assert.equal(normalized.deduplicated_merged_count >= 2, true);
  assert.equal(
    normalized.counts_by_source_layer.dynamic_analysis,
    1,
    'Duplicate dynamic observation should merge into 1 normalized evidence record',
  );
  assert.equal(
    normalized.evidence.some((e) => e.deduplicated_count >= 2),
    true,
  );
  const mergedStatic = normalized.evidence.find(
    (e) => e.title === staticResult.findings[0].title && e.source_layer === 'static_analysis',
  );
  assert.ok(mergedStatic);
  assert.equal(mergedStatic.deduplicated_count, 2);
});

test('Stage 3: Analysis API routes and SQLite scan_analyses persistence work end-to-end', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fraudlens-stage3-api-'));
  process.env.FRAUDLENS_DB_PATH = path.join(tmpDir, 'stage3.db');

  const app = createBackendApp();
  const server = app.listen(0, '127.0.0.1');

  try {
    await new Promise<void>((resolve) => server.once('listening', () => resolve()));
    const { port } = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${port}`;

    // Upload sample multi-DEX APK
    const sampleApk = buildSampleValidApk({ includeCert: true, multiDex: true });
    const form = new FormData();
    form.append(
      'apk',
      new Blob([new Uint8Array(sampleApk)], { type: 'application/vnd.android.package-archive' }),
      'stage3_e2e.apk',
    );
    const uploadRes = await fetch(`${baseUrl}/api/scans/upload`, {
      method: 'POST',
      body: form,
    });
    assert.equal(uploadRes.status, 201);
    const uploaded = (await uploadRes.json()) as { scan_id: string };

    // Before analysis, GET returns analyzed: false & dynamic unavailable
    const preAnalysisRes = await fetch(`${baseUrl}/api/scans/${uploaded.scan_id}/analysis`);
    assert.equal(preAnalysisRes.status, 200);
    const preAnalysis = (await preAnalysisRes.json()) as {
      analyzed: boolean;
      dynamic_status: string;
      dynamic_analysis: { dynamic_analysis_status: string };
    };
    assert.equal(preAnalysis.analyzed, false);
    assert.equal(preAnalysis.dynamic_status, 'unavailable');
    assert.equal(preAnalysis.dynamic_analysis.dynamic_analysis_status, 'unavailable');

    // Run static analysis
    const analyzeRes = await fetch(`${baseUrl}/api/scans/${uploaded.scan_id}/analyze`, {
      method: 'POST',
    });
    assert.equal(analyzeRes.status, 200);
    const analyzed = (await analyzeRes.json()) as {
      analyzed: boolean;
      static_status: string;
      dynamic_status: string;
      static_analysis: { findings: unknown[] };
      normalized_evidence: { total_normalized_evidence: number };
    };
    assert.equal(analyzed.analyzed, true);
    assert.equal(analyzed.static_status, 'completed');
    assert.equal(analyzed.dynamic_status, 'unavailable');
    assert.equal(analyzed.static_analysis.findings.length > 0, true);
    assert.equal(analyzed.normalized_evidence.total_normalized_evidence > 0, true);

    // Reject malformed dynamic report cleanly
    const badDynRes = await fetch(`${baseUrl}/api/scans/${uploaded.scan_id}/dynamic-report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ unsupported_key: true }),
    });
    assert.equal(badDynRes.status, 400);

    // Import valid dynamic report
    const goodDynRes = await fetch(`${baseUrl}/api/scans/${uploaded.scan_id}/dynamic-report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        source_tool: 'mobsf_dynamic',
        network_requests: [{ url: 'http://198.51.100.42:8080/payload.bin' }],
      }),
    });
    assert.equal(goodDynRes.status, 200);
    const importedBody = (await goodDynRes.json()) as {
      dynamic_status: string;
      dynamic_analysis: { observations: unknown[] };
      normalized_evidence: { counts_by_source_layer: { dynamic_analysis: number } };
    };
    assert.equal(importedBody.dynamic_status, 'imported');
    assert.equal(importedBody.dynamic_analysis.observations.length, 1);
    assert.equal(importedBody.normalized_evidence.counts_by_source_layer.dynamic_analysis, 1);

    // Verify SQLite persistence and scan status update
    const storedAnalysis = getScanAnalysis(uploaded.scan_id);
    assert.ok(storedAnalysis);
    assert.equal(storedAnalysis.dynamic_status, 'imported');
    const storedScan = getScanById(uploaded.scan_id);
    assert.equal(storedScan?.status, 'analyzed_with_dynamic');

    // Verify 400 / 404 edge handling
    const invalidIdRes = await fetch(`${baseUrl}/api/scans/bad$id/analysis`);
    assert.equal(invalidIdRes.status, 400);
    const missingIdRes = await fetch(`${baseUrl}/api/scans/nonexistent-scan-1234/analysis`);
    assert.equal(missingIdRes.status, 404);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    closeDatabase();
    delete process.env.FRAUDLENS_DB_PATH;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
