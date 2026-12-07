import zlib from 'node:zlib';
import { computeCrc32 } from '../../apk_analyzer/zipReader';

export interface ZipEntryInput {
  name: string;
  data: Buffer;
  compress?: boolean;
  overrideUncompressedSize?: number;
  overrideCompressedSize?: number;
}

export function buildZipBuffer(entries: ZipEntryInput[]): Buffer {
  const localChunks: Buffer[] = [];
  const centralChunks: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const crc = computeCrc32(entry.data);
    const useDeflate = entry.compress ?? true;
    const compressedData = useDeflate ? zlib.deflateRawSync(entry.data) : entry.data;
    const method = useDeflate ? 8 : 0;
    const declaredCompressedSize = entry.overrideCompressedSize ?? compressedData.length;
    const declaredUncompressedSize = entry.overrideUncompressedSize ?? entry.data.length;

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0x0800, 6);
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(declaredCompressedSize, 18);
    localHeader.writeUInt32LE(declaredUncompressedSize, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localChunks.push(localHeader, nameBuf, compressedData);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8);
    centralHeader.writeUInt16LE(method, 10);
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(declaredCompressedSize, 20);
    centralHeader.writeUInt32LE(declaredUncompressedSize, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralChunks.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressedData.length;
  }

  const centralDirBuffer = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDirBuffer.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, centralDirBuffer, eocd]);
}

interface AxmlAttrSpec {
  name: string;
  resourceId?: number;
  type: 'string' | 'int' | 'bool';
  value: string | number | boolean;
}

interface AxmlElementSpec {
  name: string;
  attrs?: AxmlAttrSpec[];
  children?: AxmlElementSpec[];
}

export function buildBinaryAxmlManifest(root: AxmlElementSpec): Buffer {
  const stringList: string[] = [];
  const stringMap = new Map<string, number>();

  function intern(str: string): number {
    const existing = stringMap.get(str);
    if (existing !== undefined) return existing;
    const idx = stringList.length;
    stringList.push(str);
    stringMap.set(str, idx);
    return idx;
  }

  // Reserve resource-backed attribute strings first so ResourceMap aligns cleanly
  const resourceMap: number[] = [];
  function collectStrings(node: AxmlElementSpec) {
    for (const attr of node.attrs ?? []) {
      if (attr.resourceId !== undefined) {
        const idx = intern(attr.name);
        resourceMap[idx] = attr.resourceId;
      }
    }
    for (const child of node.children ?? []) {
      collectStrings(child);
    }
  }
  collectStrings(root);

  function collectRemaining(node: AxmlElementSpec) {
    intern(node.name);
    for (const attr of node.attrs ?? []) {
      intern(attr.name);
      if (attr.type === 'string') {
        intern(String(attr.value));
      }
    }
    for (const child of node.children ?? []) {
      collectRemaining(child);
    }
  }
  collectRemaining(root);

  // Build UTF-8 StringPool chunk
  const stringDataParts: Buffer[] = [];
  const offsets: number[] = [];
  let currentDataOffset = 0;

  for (const s of stringList) {
    offsets.push(currentDataOffset);
    const utf8 = Buffer.from(s, 'utf8');
    const header = Buffer.from([s.length & 0x7f, utf8.length & 0x7f]);
    const nul = Buffer.from([0]);
    stringDataParts.push(header, utf8, nul);
    currentDataOffset += header.length + utf8.length + nul.length;
  }

  const rawStringData = Buffer.concat(stringDataParts);
  const padLen = (4 - (rawStringData.length % 4)) % 4;
  const paddedStringData = Buffer.concat([rawStringData, Buffer.alloc(padLen)]);

  const stringPoolHeaderSize = 28;
  const offsetsTableSize = stringList.length * 4;
  const stringsStart = stringPoolHeaderSize + offsetsTableSize;
  const stringPoolSize = stringsStart + paddedStringData.length;

  const stringPoolChunk = Buffer.alloc(stringPoolSize);
  stringPoolChunk.writeUInt16LE(0x0001, 0);
  stringPoolChunk.writeUInt16LE(stringPoolHeaderSize, 2);
  stringPoolChunk.writeUInt32LE(stringPoolSize, 4);
  stringPoolChunk.writeUInt32LE(stringList.length, 8);
  stringPoolChunk.writeUInt32LE(0, 12);
  stringPoolChunk.writeUInt32LE(1 << 8, 16); // UTF-8 flag
  stringPoolChunk.writeUInt32LE(stringsStart, 20);
  stringPoolChunk.writeUInt32LE(0, 24);

  for (let i = 0; i < offsets.length; i++) {
    stringPoolChunk.writeUInt32LE(offsets[i], stringPoolHeaderSize + i * 4);
  }
  paddedStringData.copy(stringPoolChunk, stringsStart);

  // Build ResourceMap chunk
  const resMapLen = Math.max(resourceMap.length, 0);
  const resMapChunk = Buffer.alloc(8 + resMapLen * 4);
  resMapChunk.writeUInt16LE(0x0180, 0);
  resMapChunk.writeUInt16LE(8, 2);
  resMapChunk.writeUInt32LE(8 + resMapLen * 4, 4);
  for (let i = 0; i < resMapLen; i++) {
    resMapChunk.writeUInt32LE(resourceMap[i] ?? 0, 8 + i * 4);
  }

  // Build XML element chunks
  const xmlChunks: Buffer[] = [];
  function emitElement(node: AxmlElementSpec) {
    const attrs = node.attrs ?? [];
    const startChunkSize = 36 + attrs.length * 20;
    const startBuf = Buffer.alloc(startChunkSize);
    startBuf.writeUInt16LE(0x0102, 0);
    startBuf.writeUInt16LE(16, 2);
    startBuf.writeUInt32LE(startChunkSize, 4);
    startBuf.writeUInt32LE(1, 8);
    startBuf.writeInt32LE(-1, 12);
    startBuf.writeInt32LE(-1, 16);
    startBuf.writeInt32LE(intern(node.name), 20);
    startBuf.writeUInt16LE(20, 24); // attributeStart
    startBuf.writeUInt16LE(20, 26); // attributeSize
    startBuf.writeUInt16LE(attrs.length, 28);

    for (let i = 0; i < attrs.length; i++) {
      const attr = attrs[i];
      const base = 36 + i * 20;
      startBuf.writeInt32LE(-1, base);
      startBuf.writeInt32LE(intern(attr.name), base + 4);

      if (attr.type === 'string') {
        const strIdx = intern(String(attr.value));
        startBuf.writeInt32LE(strIdx, base + 8);
        startBuf.writeUInt16LE(8, base + 12);
        startBuf.writeUInt8(0, base + 14);
        startBuf.writeUInt8(0x03, base + 15);
        startBuf.writeInt32LE(strIdx, base + 16);
      } else if (attr.type === 'int') {
        startBuf.writeInt32LE(-1, base + 8);
        startBuf.writeUInt16LE(8, base + 12);
        startBuf.writeUInt8(0, base + 14);
        startBuf.writeUInt8(0x10, base + 15);
        startBuf.writeInt32LE(Number(attr.value), base + 16);
      } else {
        startBuf.writeInt32LE(-1, base + 8);
        startBuf.writeUInt16LE(8, base + 12);
        startBuf.writeUInt8(0, base + 14);
        startBuf.writeUInt8(0x12, base + 15);
        startBuf.writeInt32LE(attr.value ? -1 : 0, base + 16);
      }
    }

    xmlChunks.push(startBuf);

    for (const child of node.children ?? []) {
      emitElement(child);
    }

    const endBuf = Buffer.alloc(24);
    endBuf.writeUInt16LE(0x0103, 0);
    endBuf.writeUInt16LE(16, 2);
    endBuf.writeUInt32LE(24, 4);
    endBuf.writeUInt32LE(1, 8);
    endBuf.writeInt32LE(-1, 12);
    endBuf.writeInt32LE(-1, 16);
    endBuf.writeInt32LE(intern(node.name), 20);
    xmlChunks.push(endBuf);
  }
  emitElement(root);

  const body = Buffer.concat([stringPoolChunk, resMapChunk, ...xmlChunks]);
  const fileHeader = Buffer.alloc(8);
  fileHeader.writeUInt16LE(0x0003, 0);
  fileHeader.writeUInt16LE(8, 2);
  fileHeader.writeUInt32LE(8 + body.length, 4);

  return Buffer.concat([fileHeader, body]);
}

function encodeUleb128(value: number): Buffer {
  const bytes: number[] = [];
  let v = value >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    bytes.push(b);
  } while (v !== 0);
  return Buffer.from(bytes);
}

export function buildDexBuffer(strings: string[]): Buffer {
  const stringIdsOff = 112;
  const stringDataStart = stringIdsOff + strings.length * 4;
  const dataChunks: Buffer[] = [];
  const dataOffsets: number[] = [];
  let cursor = stringDataStart;

  for (const s of strings) {
    dataOffsets.push(cursor);
    const lenBuf = encodeUleb128(s.length);
    const strBuf = Buffer.from(s, 'utf8');
    const nulBuf = Buffer.from([0]);
    dataChunks.push(lenBuf, strBuf, nulBuf);
    cursor += lenBuf.length + strBuf.length + nulBuf.length;
  }

  const totalSize = cursor;
  const dex = Buffer.alloc(totalSize);
  Buffer.from('dex\n035\0', 'ascii').copy(dex, 0);
  dex.writeUInt32LE(totalSize, 32);
  dex.writeUInt32LE(112, 36);
  dex.writeUInt32LE(0x12345678, 40);
  dex.writeUInt32LE(strings.length, 56);
  dex.writeUInt32LE(stringIdsOff, 60);

  for (let i = 0; i < dataOffsets.length; i++) {
    dex.writeUInt32LE(dataOffsets[i], stringIdsOff + i * 4);
  }

  Buffer.concat(dataChunks).copy(dex, stringDataStart);
  return dex;
}

export function buildFakeDerCertBlock(): Buffer {
  const cn = Buffer.from('FraudLens Test Signer', 'utf8');
  const tlv = Buffer.concat([Buffer.from([0x13, cn.length]), cn]);
  return Buffer.concat([Buffer.from([0x30, 0x82, 0x00, tlv.length]), tlv]);
}

export function buildSampleValidApk(options?: {
  includeCert?: boolean;
  multiDex?: boolean;
}): Buffer {
  const manifest = buildBinaryAxmlManifest({
    name: 'manifest',
    attrs: [
      { name: 'package', type: 'string', value: 'com.fraudlens.sample' },
      { name: 'versionName', resourceId: 0x0101021c, type: 'string', value: '2.4.1' },
      { name: 'versionCode', resourceId: 0x0101021b, type: 'int', value: 241 },
    ],
    children: [
      {
        name: 'uses-sdk',
        attrs: [
          { name: 'minSdkVersion', resourceId: 0x0101020c, type: 'int', value: 23 },
          { name: 'targetSdkVersion', resourceId: 0x01010270, type: 'int', value: 34 },
        ],
      },
      {
        name: 'uses-permission',
        attrs: [
          { name: 'name', resourceId: 0x01010003, type: 'string', value: 'android.permission.INTERNET' },
        ],
      },
      {
        name: 'uses-permission',
        attrs: [
          { name: 'name', resourceId: 0x01010003, type: 'string', value: 'android.permission.READ_SMS' },
        ],
      },
      {
        name: 'permission',
        attrs: [
          { name: 'name', resourceId: 0x01010003, type: 'string', value: 'com.fraudlens.sample.CUSTOM_PERM' },
        ],
      },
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
              { name: 'name', resourceId: 0x01010003, type: 'string', value: 'com.fraudlens.sample.SyncService' },
              { name: 'exported', resourceId: 0x01010010, type: 'bool', value: true },
            ],
          },
          {
            name: 'receiver',
            attrs: [
              { name: 'name', resourceId: 0x01010003, type: 'string', value: '.SmsReceiver' },
              { name: 'exported', resourceId: 0x01010010, type: 'bool', value: false },
            ],
          },
          {
            name: 'provider',
            attrs: [
              { name: 'name', resourceId: 0x01010003, type: 'string', value: '.DataProvider' },
              { name: 'exported', resourceId: 0x01010010, type: 'bool', value: false },
            ],
          },
        ],
      },
    ],
  });

  const dex1 = buildDexBuffer([
    'Landroid/telephony/SmsManager;',
    'sendTextMessage',
    'Ljava/lang/reflect/Method;',
    'https://api.example-telemetry.org/collect',
    'http://schemas.android.com/apk/res/android',
  ]);

  const entries: ZipEntryInput[] = [
    { name: 'AndroidManifest.xml', data: manifest },
    { name: 'classes.dex', data: dex1 },
    { name: 'lib/arm64-v8a/libcrypto_bridge.so', data: Buffer.from('ELF_DUMMY') },
    { name: 'assets/config.json', data: Buffer.from('{"env":"prod"}') },
  ];

  if (options?.multiDex) {
    const dex2 = buildDexBuffer([
      'Ldalvik/system/DexClassLoader;',
      'Landroid/accessibilityservice/AccessibilityService;',
      'http://198.51.100.42:8080/payload.bin',
    ]);
    entries.push({ name: 'classes2.dex', data: dex2 });
  }

  if (options?.includeCert ?? true) {
    entries.push(
      { name: 'META-INF/MANIFEST.MF', data: Buffer.from('Manifest-Version: 1.0\n') },
      { name: 'META-INF/CERT.SF', data: Buffer.from('Signature-Version: 1.0\n') },
      { name: 'META-INF/CERT.RSA', data: buildFakeDerCertBlock() },
    );
  }

  return buildZipBuffer(entries);
}
