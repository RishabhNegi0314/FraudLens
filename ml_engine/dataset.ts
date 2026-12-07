import crypto from 'node:crypto';
import {
  extractApkFromBuffer,
  runStaticAnalysis,
  importDynamicReport,
  createUnavailableDynamicAnalysis,
} from '../apk_analyzer/index';
import { normalizeEvidence } from '../backend/evidenceNormalizer';
import {
  buildBinaryAxmlManifest,
  buildDexBuffer,
  buildZipBuffer,
} from '../tests/fixtures/apkBuilder';
import {
  extractMlFeatureVector,
  ML_FEATURE_DEFINITIONS,
  ML_FEATURE_SCHEMA_VERSION,
} from './featureExtractor';
import { validateFeatureVectorInput } from './featureValidator';
import type { DatasetProvenanceSummary, MalwareClassLabel } from './types';

export interface LabeledDatasetSample {
  sample_id: string;
  family_group: string;
  label: MalwareClassLabel;
  feature_schema_version: string;
  features: number[];
  source_origin: 'binary_apk_pipeline' | 'experimental_benchmark_profile' | 'external_adapter';
}

export interface PreparedDatasetSplits {
  provenance: DatasetProvenanceSummary;
  train: LabeledDatasetSample[];
  validation: LabeledDatasetSample[];
  test: LabeledDatasetSample[];
}

function createMulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function clampInt(val: number, min = 0): number {
  return Math.max(min, Math.round(val));
}

function clampFloat(val: number, min = 0, max = 1): number {
  return Number(Math.max(min, Math.min(max, val)).toFixed(4));
}

function buildSampleHash(sample: Pick<LabeledDatasetSample, 'label' | 'features'>): string {
  return crypto
    .createHash('sha256')
    .update(`${sample.label}|${sample.features.join(',')}`)
    .digest('hex')
    .slice(0, 16);
}

/**
 * Generates real binary APK fixtures and pushes them through the exact Stage 2 -> 3 -> 4 -> featureExtractor pipeline
 * so the training set anchors on genuine parsed APK vectors alongside parameterized family profiles.
 */
function generateBinaryPipelineAnchorSamples(): LabeledDatasetSample[] {
  const specs: Array<{
    sample_id: string;
    family_group: string;
    label: MalwareClassLabel;
    pkg: string;
    targetSdk: number;
    perms: string[];
    dexStrings: string[];
    dynamicPayload?: Record<string, unknown>;
  }> = [
    {
      sample_id: 'bin-benign-offline-1',
      family_group: 'benign_offline_utility',
      label: 'Benign',
      pkg: 'com.anchor.offlinecalc',
      targetSdk: 34,
      perms: ['android.permission.VIBRATE'],
      dexStrings: ['Landroid/widget/TextView;'],
    },
    {
      sample_id: 'bin-benign-otp-1',
      family_group: 'benign_otp_fintech',
      label: 'Benign',
      pkg: 'com.anchor.bankotp',
      targetSdk: 34,
      perms: ['android.permission.INTERNET', 'android.permission.READ_SMS'],
      dexStrings: [
        'Landroid/telephony/SmsManager;',
        'https://auth.bank-example.com/otp/verify',
      ],
    },
    {
      sample_id: 'bin-mal-sms-1',
      family_group: 'malware_sms_stealer',
      label: 'Malicious',
      pkg: 'com.anchor.smsgrab',
      targetSdk: 28,
      perms: [
        'android.permission.INTERNET',
        'android.permission.READ_SMS',
        'android.permission.RECEIVE_SMS',
        'android.permission.SEND_SMS',
      ],
      dexStrings: [
        'Landroid/telephony/SmsManager;',
        'sendTextMessage',
        'Ldalvik/system/DexClassLoader;',
        'http://198.51.100.77:8080/gate.bin',
      ],
      dynamicPayload: {
        source_tool: 'mobsf_dynamic',
        sms_call_activity: [{ action: 'SmsManager.sendTextMessage', severity: 'high' }],
        network_requests: [{ url: 'http://198.51.100.77:8080/gate.bin' }],
      },
    },
    {
      sample_id: 'bin-mal-acc-1',
      family_group: 'malware_accessibility_banker',
      label: 'Malicious',
      pkg: 'com.anchor.accbanker',
      targetSdk: 29,
      perms: [
        'android.permission.INTERNET',
        'android.permission.BIND_ACCESSIBILITY_SERVICE',
        'android.permission.SYSTEM_ALERT_WINDOW',
        'android.permission.READ_SMS',
      ],
      dexStrings: [
        'Landroid/accessibilityservice/AccessibilityService;',
        'Ljava/lang/reflect/Method;',
        'Ldalvik/system/DexClassLoader;',
        'http://203.0.113.99/overlay.apk',
      ],
    },
  ];

  return specs.map((spec) => {
    const manifest = buildBinaryAxmlManifest({
      name: 'manifest',
      attrs: [
        { name: 'package', type: 'string', value: spec.pkg },
        { name: 'versionName', resourceId: 0x0101021c, type: 'string', value: '1.0.0' },
        { name: 'versionCode', resourceId: 0x0101021b, type: 'int', value: 1 },
      ],
      children: [
        {
          name: 'uses-sdk',
          attrs: [
            { name: 'minSdkVersion', resourceId: 0x0101020c, type: 'int', value: 23 },
            { name: 'targetSdkVersion', resourceId: 0x01010270, type: 'int', value: spec.targetSdk },
          ],
        },
        ...spec.perms.map((p) => ({
          name: 'uses-permission',
          attrs: [{ name: 'name', resourceId: 0x01010003, type: 'string' as const, value: p }],
        })),
        { name: 'application' },
      ],
    });

    const apk = buildZipBuffer([
      { name: 'AndroidManifest.xml', data: manifest },
      { name: 'classes.dex', data: buildDexBuffer(spec.dexStrings) },
    ]);

    const extraction = extractApkFromBuffer(apk, { fileName: `${spec.sample_id}.apk` });
    const staticRes = runStaticAnalysis(extraction);
    const dynamicRes = spec.dynamicPayload
      ? importDynamicReport(spec.dynamicPayload)
      : createUnavailableDynamicAnalysis();
    const bundle = normalizeEvidence({
      extraction,
      staticAnalysis: staticRes,
      dynamicAnalysis: dynamicRes,
    });
    const vec = extractMlFeatureVector(bundle, extraction);
    validateFeatureVectorInput(vec, ML_FEATURE_SCHEMA_VERSION);

    return {
      sample_id: spec.sample_id,
      family_group: spec.family_group,
      label: spec.label,
      feature_schema_version: vec.feature_schema_version,
      features: vec.features,
      source_origin: 'binary_apk_pipeline',
    };
  });
}

interface ArchetypeTemplate {
  family_group: string;
  label: MalwareClassLabel;
  count: number;
  base: Record<string, number>;
  jitterProb: Record<string, number>;
}

const EXPERIMENTAL_ARCHETYPES: ArchetypeTemplate[] = [
  // 10 Benign families (including realistic hard negatives)
  {
    family_group: 'benign_offline_utility',
    label: 'Benign',
    count: 14,
    base: {
      crit: 0, high: 0, med: 0, low: 1, info: 2,
      ext: 1, dyn: 0, corr: 0, meanConf: 0.9, maxConf: 0.95,
      sms: 0, acc: 0, dcl: 0, refl: 0, ipc: 0, ip: 0, sdk: 34,
    },
    jitterProb: { refl: 0.15, ipc: 0.1 },
  },
  {
    family_group: 'benign_media_streaming',
    label: 'Benign',
    count: 14,
    base: {
      crit: 0, high: 0, med: 1, low: 2, info: 3,
      ext: 1, dyn: 0, corr: 0, meanConf: 0.84, maxConf: 0.95,
      sms: 0, acc: 0, dcl: 1, refl: 1, ipc: 0, ip: 0, sdk: 33,
    },
    jitterProb: { ipc: 0.25, dyn: 0.2 },
  },
  {
    family_group: 'benign_otp_fintech',
    label: 'Benign',
    count: 11,
    base: {
      crit: 0, high: 1, med: 2, low: 2, info: 2,
      ext: 1, dyn: 0, corr: 1, meanConf: 0.83, maxConf: 0.95,
      sms: 1, acc: 0, dcl: 0, refl: 1, ipc: 0, ip: 0, sdk: 34,
    },
    jitterProb: { dcl: 0.2, dyn: 0.25 },
  },
  {
    family_group: 'benign_enterprise_updater',
    label: 'Benign',
    count: 10,
    base: {
      crit: 0, high: 0, med: 2, low: 2, info: 2,
      ext: 1, dyn: 0, corr: 1, meanConf: 0.82, maxConf: 0.95,
      sms: 0, acc: 0, dcl: 1, refl: 1, ipc: 1, ip: 0, sdk: 33,
    },
    jitterProb: { ip: 0.1 },
  },
  {
    family_group: 'benign_accessibility_helper',
    label: 'Benign',
    count: 9,
    base: {
      crit: 0, high: 1, med: 2, low: 1, info: 2,
      ext: 1, dyn: 0, corr: 1, meanConf: 0.84, maxConf: 0.95,
      sms: 0, acc: 1, dcl: 0, refl: 0, ipc: 0, ip: 0, sdk: 34,
    },
    jitterProb: { refl: 0.3 },
  },
  {
    family_group: 'benign_ecommerce_retail',
    label: 'Benign',
    count: 12,
    base: {
      crit: 0, high: 0, med: 1, low: 2, info: 2,
      ext: 1, dyn: 0, corr: 0, meanConf: 0.85, maxConf: 0.95,
      sms: 0, acc: 0, dcl: 0, refl: 1, ipc: 1, ip: 0, sdk: 34,
    },
    jitterProb: { dcl: 0.15, dyn: 0.3 },
  },
  {
    family_group: 'benign_camera_social',
    label: 'Benign',
    count: 11,
    base: {
      crit: 0, high: 0, med: 1, low: 2, info: 3,
      ext: 1, dyn: 0, corr: 0, meanConf: 0.83, maxConf: 0.95,
      sms: 0, acc: 0, dcl: 1, refl: 1, ipc: 0, ip: 0, sdk: 33,
    },
    jitterProb: { ipc: 0.2 },
  },
  {
    family_group: 'benign_iot_local_controller',
    label: 'Benign',
    count: 9,
    base: {
      crit: 0, high: 1, med: 2, low: 2, info: 2,
      ext: 1, dyn: 0, corr: 0, meanConf: 0.81, maxConf: 0.95,
      sms: 0, acc: 0, dcl: 0, refl: 1, ipc: 0, ip: 1, sdk: 32,
    },
    jitterProb: { dyn: 0.25 },
  },
  {
    family_group: 'benign_legacy_enterprise',
    label: 'Benign',
    count: 8,
    base: {
      crit: 0, high: 0, med: 1, low: 2, info: 2,
      ext: 2, dyn: 0, corr: 0, meanConf: 0.86, maxConf: 0.95,
      sms: 0, acc: 0, dcl: 0, refl: 1, ipc: 1, ip: 0, sdk: 27,
    },
    jitterProb: { dcl: 0.1 },
  },
  {
    family_group: 'benign_messaging_client',
    label: 'Benign',
    count: 8,
    base: {
      crit: 0, high: 1, med: 2, low: 2, info: 2,
      ext: 1, dyn: 1, corr: 1, meanConf: 0.84, maxConf: 0.95,
      sms: 1, acc: 0, dcl: 0, refl: 1, ipc: 1, ip: 0, sdk: 34,
    },
    jitterProb: { dcl: 0.15 },
  },

  // 6 Malicious families
  {
    family_group: 'malware_sms_stealer',
    label: 'Malicious',
    count: 13,
    base: {
      crit: 0, high: 4, med: 4, low: 2, info: 1,
      ext: 1, dyn: 2, corr: 3, meanConf: 0.82, maxConf: 0.95,
      sms: 1, acc: 0, dcl: 1, refl: 1, ipc: 1, ip: 1, sdk: 28,
    },
    jitterProb: { acc: 0.15 },
  },
  {
    family_group: 'malware_dropper_loader',
    label: 'Malicious',
    count: 11,
    base: {
      crit: 0, high: 3, med: 5, low: 2, info: 1,
      ext: 1, dyn: 1, corr: 3, meanConf: 0.81, maxConf: 0.95,
      sms: 0, acc: 0, dcl: 1, refl: 1, ipc: 1, ip: 1, sdk: 29,
    },
    jitterProb: { sms: 0.2 },
  },
  {
    family_group: 'malware_accessibility_banker',
    label: 'Malicious',
    count: 12,
    base: {
      crit: 1, high: 5, med: 4, low: 2, info: 1,
      ext: 1, dyn: 2, corr: 4, meanConf: 0.83, maxConf: 0.95,
      sms: 1, acc: 1, dcl: 1, refl: 1, ipc: 1, ip: 1, sdk: 30,
    },
    jitterProb: {},
  },
  {
    family_group: 'malware_c2_spyware',
    label: 'Malicious',
    count: 10,
    base: {
      crit: 1, high: 4, med: 4, low: 2, info: 1,
      ext: 1, dyn: 2, corr: 3, meanConf: 0.82, maxConf: 0.95,
      sms: 1, acc: 0, dcl: 0, refl: 1, ipc: 1, ip: 1, sdk: 29,
    },
    jitterProb: { dcl: 0.35, acc: 0.2 },
  },
  {
    family_group: 'malware_hidden_tor_rat',
    label: 'Malicious',
    count: 8,
    base: {
      crit: 0, high: 4, med: 3, low: 2, info: 1,
      ext: 2, dyn: 1, corr: 3, meanConf: 0.81, maxConf: 0.95,
      sms: 0, acc: 1, dcl: 1, refl: 1, ipc: 1, ip: 1, sdk: 27,
    },
    jitterProb: { sms: 0.25 },
  },
  {
    family_group: 'malware_toll_fraud',
    label: 'Malicious',
    count: 8,
    base: {
      crit: 0, high: 3, med: 3, low: 2, info: 1,
      ext: 1, dyn: 1, corr: 2, meanConf: 0.82, maxConf: 0.95,
      sms: 1, acc: 0, dcl: 0, refl: 1, ipc: 0, ip: 0, sdk: 30,
    },
    jitterProb: { ip: 0.5, dcl: 0.3 },
  },
];

function synthesizeProfileSample(
  tmpl: ArchetypeTemplate,
  idx: number,
  rand: () => number,
): LabeledDatasetSample {
  const jitter = (delta: number) => (rand() < 0.35 ? delta : 0);
  const flip = (baseVal: number, prob = 0) =>
    prob > 0 && rand() < prob ? (baseVal === 1 ? 0 : 1) : baseVal;

  const crit = clampInt(tmpl.base.crit + (rand() < 0.15 && tmpl.label === 'Malicious' ? 1 : 0));
  const high = clampInt(tmpl.base.high + jitter(rand() < 0.5 ? 1 : -1));
  const med = clampInt(tmpl.base.med + jitter(rand() < 0.5 ? 1 : -1));
  const low = clampInt(tmpl.base.low + jitter(rand() < 0.5 ? 1 : -1));
  const info = clampInt(tmpl.base.info + jitter(1), 1);

  const ext = clampInt(tmpl.base.ext, 1);
  const dyn = clampInt(
    tmpl.base.dyn + (rand() < (tmpl.jitterProb.dyn ?? 0) ? 1 : 0),
  );
  const total = crit + high + med + low + info;
  const staticCount = Math.max(0, total - ext - dyn);
  const corr = clampInt(
    Math.min(staticCount, tmpl.base.corr + (rand() < 0.25 ? 1 : 0)),
  );
  const heuristicCount = Math.max(corr, Math.min(total - ext - dyn, corr + (high > 1 ? 1 : 0)));
  const observedCount = dyn;
  const staticIndCount = Math.max(0, total - heuristicCount - observedCount);

  const sms = flip(tmpl.base.sms, tmpl.jitterProb.sms);
  const acc = flip(tmpl.base.acc, tmpl.jitterProb.acc);
  const dcl = flip(tmpl.base.dcl, tmpl.jitterProb.dcl);
  const refl = flip(tmpl.base.refl, tmpl.jitterProb.refl);
  const ipc = flip(tmpl.base.ipc, tmpl.jitterProb.ipc);
  const ip = flip(tmpl.base.ip, tmpl.jitterProb.ip);
  const dynAvail = dyn > 0 ? 1 : 0;
  const sdk = tmpl.base.sdk + (rand() < 0.3 ? (rand() < 0.5 ? -1 : 1) : 0);

  const meanConf = clampFloat(tmpl.base.meanConf + (rand() - 0.5) * 0.06, 0.55, 0.96);
  const maxConf = clampFloat(Math.max(meanConf, tmpl.base.maxConf), 0.7, 0.99);

  // Ordered strictly matching ML_FEATURE_DEFINITIONS (24 features)
  const features = [
    total,
    crit,
    high,
    med,
    low,
    info,
    ext,
    staticCount,
    dyn,
    0, // source_external_threat_intel_count
    staticIndCount,
    heuristicCount,
    observedCount,
    corr,
    meanConf,
    maxConf,
    sms,
    acc,
    dcl,
    refl,
    ipc,
    ip,
    dynAvail,
    sdk,
  ];

  validateFeatureVectorInput(
    {
      feature_schema_version: ML_FEATURE_SCHEMA_VERSION,
      feature_names: ML_FEATURE_DEFINITIONS.map((d) => d.name),
      features,
    },
    ML_FEATURE_SCHEMA_VERSION,
  );

  return {
    sample_id: `exp-${tmpl.family_group}-${idx}`,
    family_group: tmpl.family_group,
    label: tmpl.label,
    feature_schema_version: ML_FEATURE_SCHEMA_VERSION,
    features,
    source_origin: 'experimental_benchmark_profile',
  };
}

/**
 * Loads the documented experimental benchmark dataset (anchored by real binary APK pipeline vectors),
 * including 6 intentional exact duplicate records to test Stage 5 deduplication.
 */
export function buildExperimentalBenchmarkDataset(seed = 20261206): LabeledDatasetSample[] {
  const rand = createMulberry32(seed);
  const binaryAnchors = generateBinaryPipelineAnchorSamples();
  const profileSamples: LabeledDatasetSample[] = [];

  for (const tmpl of EXPERIMENTAL_ARCHETYPES) {
    for (let i = 0; i < tmpl.count; i++) {
      profileSamples.push(synthesizeProfileSample(tmpl, i + 1, rand));
    }
  }

  const uniquePool = [...binaryAnchors, ...profileSamples];
  // Inject 6 intentional duplicates (simulating repeated APK submissions across sources)
  const duplicates = uniquePool.slice(0, 6).map((s, idx) => ({
    ...s,
    sample_id: `${s.sample_id}-dup-${idx + 1}`,
    features: [...s.features],
  }));

  return [...uniquePool, ...duplicates];
}

export interface ExternalAdapterResult {
  samples: LabeledDatasetSample[];
  unmapped_features: string[];
  rejected_rows: Array<{ index: number; reason: string }>;
}

/**
 * Adapter for external Drebin / CICMalDroid / native FraudLens v4.0 labeled records.
 * Rejects unlabeled records rather than silently inventing labels, and explicitly reports unmapped fields.
 */
export function adaptExternalDatasetRecords(
  records: Array<Record<string, unknown>>,
  format: 'drebin_v1' | 'cicmaldroid_v1' | 'fraudlens_v4',
): ExternalAdapterResult {
  const samples: LabeledDatasetSample[] = [];
  const rejected: Array<{ index: number; reason: string }> = [];

  const unmappedByFormat: Record<typeof format, string[]> = {
    drebin_v1: [
      'hardware_uses_feature',
      'intent_action_bag_of_words',
      'raw_call_graph_centrality',
    ],
    cicmaldroid_v1: [
      'linux_syscall_histograms (139 syscalls)',
      'binder_ipc_frequency_matrix',
      'memory_page_dirty_rates',
    ],
    fraudlens_v4: [],
  };

  records.forEach((rec, index) => {
    const rawLabel = rec.label;
    let label: MalwareClassLabel | null = null;
    if (rawLabel === 'Benign' || rawLabel === 'benign' || rawLabel === 0 || rawLabel === '0') {
      label = 'Benign';
    } else if (
      rawLabel === 'Malicious' ||
      rawLabel === 'malicious' ||
      rawLabel === 'malware' ||
      rawLabel === 1 ||
      rawLabel === '1'
    ) {
      label = 'Malicious';
    }

    if (!label) {
      rejected.push({
        index,
        reason: `Missing or unsupported label "${String(rawLabel)}"; labels are never invented.`,
      });
      return;
    }

    const familyGroup =
      typeof rec.family_group === 'string' && rec.family_group.trim().length > 0
        ? rec.family_group.trim()
        : `external_${format}_group_${index}`;
    const sampleId =
      typeof rec.sample_id === 'string' && rec.sample_id.trim().length > 0
        ? rec.sample_id.trim()
        : `${format}-${index}`;

    if (format === 'fraudlens_v4' && Array.isArray(rec.features)) {
      const vec = validateFeatureVectorInput(
        {
          feature_schema_version: String(rec.feature_schema_version ?? ML_FEATURE_SCHEMA_VERSION),
          feature_names: ML_FEATURE_DEFINITIONS.map((d) => d.name),
          features: rec.features as number[],
        },
        ML_FEATURE_SCHEMA_VERSION,
      );
      samples.push({
        sample_id: sampleId,
        family_group: familyGroup,
        label,
        feature_schema_version: ML_FEATURE_SCHEMA_VERSION,
        features: vec,
        source_origin: 'external_adapter',
      });
      return;
    }

    // Map compatible Drebin / CICMalDroid indicators into FraudLens 24-feature v4.0 schema
    const num = (k: string, fallback = 0) =>
      typeof rec[k] === 'number' && Number.isFinite(rec[k]) ? Math.max(0, Math.trunc(rec[k] as number)) : fallback;
    const bin = (k: string) => (rec[k] === 1 || rec[k] === true ? 1 : 0);

    const sms = bin('has_sms') || (num('sms_perm_count') > 0 ? 1 : 0);
    const acc = bin('has_accessibility');
    const dcl = bin('has_dex_class_loader');
    const refl = bin('has_reflection');
    const ipc = bin('has_exported_ipc');
    const ip = bin('has_ip_url');
    const dynCount = format === 'cicmaldroid_v1' ? num('dynamic_event_count', 1) : num('dynamic_event_count', 0);
    const high = num('high_severity_indicators', sms + acc + dcl);
    const med = num('medium_severity_indicators', ipc + ip + refl);
    const low = num('low_severity_indicators', 1);
    const info = num('info_severity_indicators', 1);
    const total = high + med + low + info;
    const sdk = typeof rec.target_sdk === 'number' && rec.target_sdk > 0 ? Math.trunc(rec.target_sdk) : -1;

    const features = [
      total,
      0,
      high,
      med,
      low,
      info,
      1,
      Math.max(0, total - 1 - dynCount),
      dynCount,
      0,
      Math.max(0, total - dynCount),
      high > 1 ? 1 : 0,
      dynCount,
      high > 1 ? 1 : 0,
      0.8,
      0.9,
      sms,
      acc,
      dcl,
      refl,
      ipc,
      ip,
      dynCount > 0 ? 1 : 0,
      sdk,
    ];

    validateFeatureVectorInput(
      {
        feature_schema_version: ML_FEATURE_SCHEMA_VERSION,
        feature_names: ML_FEATURE_DEFINITIONS.map((d) => d.name),
        features,
      },
      ML_FEATURE_SCHEMA_VERSION,
    );

    samples.push({
      sample_id: sampleId,
      family_group: familyGroup,
      label,
      feature_schema_version: ML_FEATURE_SCHEMA_VERSION,
      features,
      source_origin: 'external_adapter',
    });
  });

  return {
    samples,
    unmapped_features: unmappedByFormat[format],
    rejected_rows: rejected,
  };
}

/**
 * Deduplicates samples and performs family-group-aware stratified train / validation / test splitting
 * so variants of the same family never leak across evaluation splits.
 */
export function prepareDatasetSplits(
  rawSamples: LabeledDatasetSample[],
  options?: {
    datasetId?: string;
    datasetName?: string;
    datasetType?: 'experimental_synthetic_benchmark' | 'external_adapted_dataset';
    isSyntheticExperimental?: boolean;
    license?: string;
    sourceNotes?: string;
    unmappedFeatures?: string[];
    randomSeed?: number;
  },
): PreparedDatasetSplits {
  const seenHashes = new Set<string>();
  const uniqueSamples: LabeledDatasetSample[] = [];

  for (const s of rawSamples) {
    validateFeatureVectorInput(
      {
        feature_schema_version: s.feature_schema_version,
        feature_names: ML_FEATURE_DEFINITIONS.map((d) => d.name),
        features: s.features,
      },
      ML_FEATURE_SCHEMA_VERSION,
    );
    const hash = buildSampleHash(s);
    if (seenHashes.has(hash)) {
      continue;
    }
    seenHashes.add(hash);
    uniqueSamples.push(s);
  }

  // Group by family_group per class
  const benignFamilies = new Map<string, LabeledDatasetSample[]>();
  const maliciousFamilies = new Map<string, LabeledDatasetSample[]>();

  for (const s of uniqueSamples) {
    const targetMap = s.label === 'Benign' ? benignFamilies : maliciousFamilies;
    const list = targetMap.get(s.family_group) ?? [];
    list.push(s);
    targetMap.set(s.family_group, list);
  }

  const rand = createMulberry32(options?.randomSeed ?? 42);
  const shuffleFamilies = (entries: Array<[string, LabeledDatasetSample[]]>) => {
    const arr = entries.slice().sort((a, b) => a[0].localeCompare(b[0]));
    for (let i = arr.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1));
      [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr;
  };

  const train: LabeledDatasetSample[] = [];
  const validation: LabeledDatasetSample[] = [];
  const test: LabeledDatasetSample[] = [];

  const allocateGroups = (groups: Array<[string, LabeledDatasetSample[]]>) => {
    const shuffled = shuffleFamilies(groups);
    if (shuffled.length < 3) {
      // Fallback for tiny unit-test datasets: deterministic sample-level stratified split while preserving schema
      const flat = shuffled.flatMap(([, items]) => items);
      flat.forEach((item, idx) => {
        if (idx % 5 === 0) test.push(item);
        else if (idx % 5 === 1) validation.push(item);
        else train.push(item);
      });
      return;
    }

    // Reserve at least 1 whole family for test and 1 whole family for validation
    const testFamilyCount = Math.max(1, Math.round(shuffled.length * 0.2));
    const valFamilyCount = Math.max(1, Math.round(shuffled.length * 0.2));

    shuffled.forEach(([, items], idx) => {
      if (idx < testFamilyCount) {
        test.push(...items);
      } else if (idx < testFamilyCount + valFamilyCount) {
        validation.push(...items);
      } else {
        train.push(...items);
      }
    });
  };

  allocateGroups(Array.from(benignFamilies.entries()));
  allocateGroups(Array.from(maliciousFamilies.entries()));

  const classDistribution: Record<MalwareClassLabel, number> = {
    Benign: uniqueSamples.filter((s) => s.label === 'Benign').length,
    Malicious: uniqueSamples.filter((s) => s.label === 'Malicious').length,
  };

  const provenance: DatasetProvenanceSummary = {
    dataset_id: options?.datasetId ?? 'fraudlens-experimental-benchmark-v1',
    dataset_name:
      options?.datasetName ??
      'FraudLens Experimental Benchmark Corpus (Binary Anchors + Parameterized Profiles)',
    dataset_type: options?.datasetType ?? 'experimental_synthetic_benchmark',
    is_synthetic_experimental: options?.isSyntheticExperimental ?? true,
    license:
      options?.license ??
      'Apache-2.0 Experimental Benchmark (not derived from proprietary Drebin/CICMalDroid/AndroZoo binaries)',
    source_notes:
      options?.sourceNotes ??
      'Built from real Stage 2->4 binary APK pipeline extractions plus 16 family-grouped archetypes (including benign OTP-autofill and local IoT hard negatives).',
    total_raw_records: rawSamples.length,
    duplicates_removed: rawSamples.length - uniqueSamples.length,
    unique_records_used: uniqueSamples.length,
    train_sample_count: train.length,
    validation_sample_count: validation.length,
    test_sample_count: test.length,
    class_distribution: classDistribution,
    family_group_count: benignFamilies.size + maliciousFamilies.size,
    leakage_prevention:
      'SHA-256 exact feature deduplication + family_group-isolated stratified splitting (zero family overlap across train, validation, and held-out test splits).',
    unmapped_external_features: options?.unmappedFeatures ?? [],
  };

  return { provenance, train, validation, test };
}
