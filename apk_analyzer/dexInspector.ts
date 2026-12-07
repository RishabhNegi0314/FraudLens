import type {
  ApiIndicator,
  DexInspectionResult,
  ExtractedUrlFinding,
  SuspiciousStringFinding,
} from './types';

interface ApiRule {
  category: ApiIndicator['category'];
  indicator: string;
  patterns: RegExp[];
}

const API_RULES: ApiRule[] = [
  {
    category: 'sms',
    indicator: 'SmsManager / SMS Messaging API',
    patterns: [
      /Landroid\/telephony\/SmsManager;/i,
      /sendTextMessage/i,
      /sendMultipartTextMessage/i,
      /android\.provider\.Telephony/i,
      /createFromPdu/i,
    ],
  },
  {
    category: 'telephony',
    indicator: 'TelephonyManager / Device Identifier API',
    patterns: [
      /Landroid\/telephony\/TelephonyManager;/i,
      /getDeviceId/i,
      /getImei/i,
      /getSubscriberId/i,
      /getLine1Number/i,
      /Landroid\/telecom\/TelecomManager;/i,
    ],
  },
  {
    category: 'accessibility',
    indicator: 'AccessibilityService Automation API',
    patterns: [
      /Landroid\/accessibilityservice\/AccessibilityService;/i,
      /Landroid\/view\/accessibility\/AccessibilityNodeInfo;/i,
      /performGlobalAction/i,
      /onAccessibilityEvent/i,
    ],
  },
  {
    category: 'reflection',
    indicator: 'Java Reflection API',
    patterns: [
      /Ljava\/lang\/reflect\/Method;/i,
      /getDeclaredMethod/i,
      /setAccessible/i,
      /Class\.forName/i,
    ],
  },
  {
    category: 'dynamic_code_loading',
    indicator: 'Dynamic DEX / Class Loading API',
    patterns: [
      /Ldalvik\/system\/DexClassLoader;/i,
      /Ldalvik\/system\/InMemoryDexClassLoader;/i,
      /Ldalvik\/system\/PathClassLoader;/i,
      /Ldalvik\/system\/BaseDexClassLoader;/i,
      /loadDex/i,
    ],
  },
  {
    category: 'execution',
    indicator: 'Native Shell / Process Execution API',
    patterns: [
      /Ljava\/lang\/Runtime;->exec/i,
      /Ljava\/lang\/ProcessBuilder;/i,
      /System;->loadLibrary/i,
    ],
  },
  {
    category: 'network',
    indicator: 'HTTP / Socket Network API',
    patterns: [
      /Ljava\/net\/HttpURLConnection;/i,
      /Ljavax\/net\/ssl\/HttpsURLConnection;/i,
      /Lokhttp3\/OkHttpClient;/i,
      /Ljava\/net\/Socket;/i,
      /Landroid\/webkit\/WebView;/i,
    ],
  },
  {
    category: 'crypto',
    indicator: 'Cryptographic Cipher API',
    patterns: [
      /Ljavax\/crypto\/Cipher;/i,
      /Ljavax\/crypto\/spec\/SecretKeySpec;/i,
    ],
  },
  {
    category: 'file_system',
    indicator: 'File & External Storage Access API',
    patterns: [
      /getExternalStorageDirectory/i,
      /getExternalFilesDir/i,
      /Ljava\/io\/FileOutputStream;/i,
      /Ljava\/io\/FileInputStream;/i,
      /openFileOutput/i,
      /\/data\/data\//i,
    ],
  },
  {
    category: 'webview',
    indicator: 'WebView & JavaScript Bridge API',
    patterns: [
      /addJavascriptInterface/i,
      /setJavaScriptEnabled/i,
      /Landroid\/webkit\/WebViewClient;/i,
      /evaluateJavascript/i,
    ],
  },
];

const IGNORED_SCHEMA_HOSTS = new Set([
  'schemas.android.com',
  'www.w3.org',
  'xml.org',
  'ns.adobe.com',
]);

const URL_REGEX = /https?:\/\/[^\s"'<>\\`]+/gi;
const IPV4_URL_OR_HOST = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/;

function readUleb128(buf: Buffer, offset: number): { value: number; nextOffset: number } | null {
  let result = 0;
  let shift = 0;
  let pos = offset;

  for (let i = 0; i < 5; i++) {
    if (pos >= buf.length) return null;
    const byte = buf[pos++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result >>> 0, nextOffset: pos };
    }
    shift += 7;
  }
  return null;
}

export function extractDexStrings(dexBuffer: Buffer): {
  validHeader: boolean;
  dexVersion: string | null;
  strings: string[];
  warning?: string;
} {
  if (dexBuffer.length < 112) {
    return {
      validHeader: false,
      dexVersion: null,
      strings: [],
      warning: 'DEX file is smaller than the 112-byte DEX header.',
    };
  }

  const magicPrefix = dexBuffer.toString('ascii', 0, 4);
  const versionBytes = dexBuffer.toString('ascii', 4, 7);
  const magicNull = dexBuffer[7];

  if (magicPrefix !== 'dex\n' || !/^\d{3}$/.test(versionBytes) || magicNull !== 0) {
    return {
      validHeader: false,
      dexVersion: null,
      strings: [],
      warning: 'Invalid DEX magic header.',
    };
  }

  const fileSize = dexBuffer.readUInt32LE(32);
  const headerSize = dexBuffer.readUInt32LE(36);
  const stringIdsSize = dexBuffer.readUInt32LE(56);
  const stringIdsOff = dexBuffer.readUInt32LE(60);

  if (headerSize < 112 || fileSize > dexBuffer.length) {
    return {
      validHeader: false,
      dexVersion: versionBytes,
      strings: [],
      warning: `DEX header bounds mismatch (headerSize=${headerSize}, declaredFileSize=${fileSize}, actual=${dexBuffer.length}).`,
    };
  }

  if (stringIdsSize > 500_000) {
    return {
      validHeader: false,
      dexVersion: versionBytes,
      strings: [],
      warning: `DEX string_ids_size (${stringIdsSize}) exceeds inspection cap.`,
    };
  }

  if (stringIdsOff + stringIdsSize * 4 > dexBuffer.length) {
    return {
      validHeader: false,
      dexVersion: versionBytes,
      strings: [],
      warning: 'DEX string_ids table extends beyond file bounds.',
    };
  }

  const strings: string[] = [];
  for (let i = 0; i < stringIdsSize; i++) {
    const strDataOff = dexBuffer.readUInt32LE(stringIdsOff + i * 4);
    if (strDataOff >= dexBuffer.length) continue;

    const uleb = readUleb128(dexBuffer, strDataOff);
    if (!uleb) continue;

    let end = uleb.nextOffset;
    const maxScan = Math.min(dexBuffer.length, uleb.nextOffset + 4096);
    while (end < maxScan && dexBuffer[end] !== 0) {
      end++;
    }

    if (end > uleb.nextOffset) {
      strings.push(dexBuffer.toString('utf8', uleb.nextOffset, end));
    }
  }

  return {
    validHeader: true,
    dexVersion: versionBytes,
    strings,
  };
}

export function inspectDexEntries(
  dexEntries: Array<{ fileName: string; buffer: Buffer }>,
): DexInspectionResult {
  const dexFiles: DexInspectionResult['dex_files'] = [];
  const apiIndicators: ApiIndicator[] = [];
  const suspiciousStrings: SuspiciousStringFinding[] = [];
  const urls: ExtractedUrlFinding[] = [];
  const warnings: string[] = [];

  const seenApis = new Set<string>();
  const seenUrls = new Set<string>();
  const seenSuspicious = new Set<string>();
  let omittedUrlsCount = 0;
  let omittedSuspiciousCount = 0;

  if (dexEntries.length === 0) {
    warnings.push('No classes*.dex bytecode files found inside the APK archive.');
  }

  for (const entry of dexEntries) {
    const parsed = extractDexStrings(entry.buffer);
    dexFiles.push({
      file_name: entry.fileName,
      size_bytes: entry.buffer.length,
      valid_header: parsed.validHeader,
      dex_version: parsed.dexVersion,
      string_count: parsed.strings.length,
    });

    if (parsed.warning) {
      warnings.push(`${entry.fileName}: ${parsed.warning}`);
    }

    for (const str of parsed.strings) {
      // 1. API reference indicators
      for (const rule of API_RULES) {
        if (rule.patterns.some((pat) => pat.test(str))) {
          const dedupKey = `${rule.category}|${rule.indicator}|${entry.fileName}`;
          if (!seenApis.has(dedupKey)) {
            seenApis.add(dedupKey);
            apiIndicators.push({
              category: rule.category,
              indicator: rule.indicator,
              matched_string: str.slice(0, 180),
              source: entry.fileName,
            });
          }
        }
      }

      // 2. Embedded URLs
      const urlMatches = str.match(URL_REGEX);
      if (urlMatches) {
        for (const rawUrl of urlMatches) {
          const cleaned = rawUrl.replace(/[),.;'"\]}`]+$/, '');
          try {
            const parsedUrl = new URL(cleaned);
            if (IGNORED_SCHEMA_HOSTS.has(parsedUrl.hostname.toLowerCase())) {
              continue;
            }
            const urlKey = `${cleaned}|${entry.fileName}`;
            if (!seenUrls.has(urlKey)) {
              seenUrls.add(urlKey);
              if (urls.length < 200) {
                urls.push({
                  url: cleaned,
                  domain: parsedUrl.hostname,
                  source: entry.fileName,
                });
              } else {
                omittedUrlsCount++;
              }
            }
          } catch {
            // Ignore malformed URL fragment
          }
        }
      }

      // 3. Suspicious command/network strings
      let suspReason: string | null = null;
      if (/\/system\/(?:x?bin)\/su\b/i.test(str) || /\bpm\s+install\b/i.test(str)) {
        suspReason = 'Privilege escalation or silent package command string';
      } else if (/\.onion\b/i.test(str)) {
        suspReason = 'Tor hidden service domain indicator';
      } else if (
        IPV4_URL_OR_HOST.test(str) &&
        !/^(127\.0\.0\.1|0\.0\.0\.0|255\.255\.255\.255)$/.test(str.trim()) &&
        str.length < 120
      ) {
        suspReason = 'Hardcoded IPv4 endpoint string';
      } else if (/DexClassLoader|InMemoryDexClassLoader/i.test(str)) {
        suspReason = 'Dynamic bytecode loader class reference';
      }

      if (suspReason) {
        const key = `${str}|${entry.fileName}`;
        if (!seenSuspicious.has(key)) {
          seenSuspicious.add(key);
          if (suspiciousStrings.length < 100) {
            suspiciousStrings.push({
              value: str.slice(0, 200),
              reason: suspReason,
              source: entry.fileName,
            });
          } else {
            omittedSuspiciousCount++;
          }
        }
      }
    }
  }

  if (omittedUrlsCount > 0) {
    warnings.push(
      `URL extraction capped at 200 entries (${omittedUrlsCount} additional unique DEX URL occurrences omitted).`,
    );
  }

  if (omittedSuspiciousCount > 0) {
    warnings.push(
      `Suspicious string extraction capped at 100 entries (${omittedSuspiciousCount} additional matches omitted).`,
    );
  }

  return {
    dex_files: dexFiles,
    api_indicators: apiIndicators,
    suspicious_strings: suspiciousStrings,
    urls,
    warnings,
  };
}
