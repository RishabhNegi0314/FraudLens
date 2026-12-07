import type { ExportedComponentInfo, ManifestExtractionResult } from './types';

export class AxmlParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AxmlParseError';
  }
}

const RES_XML_TYPE = 0x0003;
const RES_STRING_POOL_TYPE = 0x0001;
const RES_XML_RESOURCE_MAP_TYPE = 0x0180;
const RES_XML_START_ELEMENT_TYPE = 0x0102;
const RES_XML_END_ELEMENT_TYPE = 0x0103;

const UTF8_FLAG = 1 << 8;

const TYPE_REFERENCE = 0x01;
const TYPE_STRING = 0x03;
const TYPE_INT_DEC = 0x10;
const TYPE_INT_HEX = 0x11;
const TYPE_INT_BOOLEAN = 0x12;

// Standard Android framework attribute resource IDs (android:*)
const ANDROID_ATTR_IDS: Record<number, string> = {
  0x01010003: 'name',
  0x01010006: 'permission',
  0x01010010: 'exported',
  0x0101001e: 'authorities',
  0x0101020c: 'minSdkVersion',
  0x0101021b: 'versionCode',
  0x0101021c: 'versionName',
  0x01010270: 'targetSdkVersion',
};

function readUtf8Length(buf: Buffer, offset: number): { length: number; nextOffset: number } {
  if (offset >= buf.length) {
    throw new AxmlParseError('Truncated UTF-8 string length in AXML string pool.');
  }
  const first = buf[offset];
  if ((first & 0x80) !== 0) {
    if (offset + 1 >= buf.length) {
      throw new AxmlParseError('Truncated 2-byte UTF-8 string length in AXML string pool.');
    }
    const second = buf[offset + 1];
    return {
      length: ((first & 0x7f) << 8) | second,
      nextOffset: offset + 2,
    };
  }
  return { length: first, nextOffset: offset + 1 };
}

function readUtf16Length(buf: Buffer, offset: number): { length: number; nextOffset: number } {
  if (offset + 2 > buf.length) {
    throw new AxmlParseError('Truncated UTF-16 string length in AXML string pool.');
  }
  const first = buf.readUInt16LE(offset);
  if ((first & 0x8000) !== 0) {
    if (offset + 4 > buf.length) {
      throw new AxmlParseError('Truncated 4-byte UTF-16 string length in AXML string pool.');
    }
    const second = buf.readUInt16LE(offset + 2);
    return {
      length: ((first & 0x7fff) << 16) | second,
      nextOffset: offset + 4,
    };
  }
  return { length: first, nextOffset: offset + 2 };
}

function parseStringPool(buf: Buffer, chunkStart: number, chunkSize: number): string[] {
  if (chunkSize < 28 || chunkStart + chunkSize > buf.length) {
    throw new AxmlParseError('Malformed AXML StringPool chunk header.');
  }

  const stringCount = buf.readUInt32LE(chunkStart + 8);
  const flags = buf.readUInt32LE(chunkStart + 16);
  const stringsStart = buf.readUInt32LE(chunkStart + 20);
  const isUtf8 = (flags & UTF8_FLAG) !== 0;

  if (stringCount > 200_000) {
    throw new AxmlParseError('AXML StringPool exceeds reasonable string count.');
  }

  const offsetsTableStart = chunkStart + 28;
  const offsetsTableEnd = offsetsTableStart + stringCount * 4;
  const poolBase = chunkStart + stringsStart;
  const chunkEnd = chunkStart + chunkSize;

  if (offsetsTableEnd > chunkEnd || poolBase > chunkEnd) {
    throw new AxmlParseError('AXML StringPool offset tables out of bounds.');
  }

  const strings: string[] = [];
  for (let i = 0; i < stringCount; i++) {
    const relOffset = buf.readUInt32LE(offsetsTableStart + i * 4);
    const strOffset = poolBase + relOffset;
    if (strOffset >= chunkEnd) {
      throw new AxmlParseError(`AXML string index ${i} points outside StringPool bounds.`);
    }

    if (isUtf8) {
      const charLen = readUtf8Length(buf, strOffset);
      const byteLen = readUtf8Length(buf, charLen.nextOffset);
      const dataStart = byteLen.nextOffset;
      const dataEnd = dataStart + byteLen.length;
      if (dataEnd > chunkEnd) {
        throw new AxmlParseError(`AXML UTF-8 string ${i} extends past StringPool end.`);
      }
      strings.push(buf.toString('utf8', dataStart, dataEnd));
    } else {
      const charLen = readUtf16Length(buf, strOffset);
      const dataStart = charLen.nextOffset;
      const dataEnd = dataStart + charLen.length * 2;
      if (dataEnd > chunkEnd) {
        throw new AxmlParseError(`AXML UTF-16 string ${i} extends past StringPool end.`);
      }
      strings.push(buf.toString('utf16le', dataStart, dataEnd));
    }
  }

  return strings;
}

interface ElementFrame {
  name: string;
  attributes: Record<string, string | number | boolean>;
  hasIntentFilter: boolean;
}

function resolveComponentClassName(rawName: string, packageName: string | null): string {
  if (!rawName) return rawName;
  if (rawName.startsWith('.')) {
    return packageName ? `${packageName}${rawName}` : rawName;
  }
  if (!rawName.includes('.') && packageName) {
    return `${packageName}.${rawName}`;
  }
  return rawName;
}

export function parseBinaryAndroidManifest(buffer: Buffer): ManifestExtractionResult {
  if (buffer.length < 8) {
    throw new AxmlParseError('AndroidManifest.xml is too small to be valid binary AXML.');
  }

  const fileType = buffer.readUInt16LE(0);
  const headerSize = buffer.readUInt16LE(2);
  const fileSize = buffer.readUInt32LE(4);

  if (fileType !== RES_XML_TYPE) {
    throw new AxmlParseError(
      `Unsupported manifest format (expected binary AXML 0x0003, got 0x${fileType.toString(16)}).`,
    );
  }

  if (headerSize < 8 || fileSize > buffer.length || fileSize < headerSize) {
    throw new AxmlParseError('Malformed AXML file header dimensions.');
  }

  let strings: string[] = [];
  let resourceMap: number[] = [];
  const warnings: string[] = [];

  let packageName: string | null = null;
  let versionName: string | null = null;
  let versionCode: string | null = null;
  let minSdk: number | null = null;
  let targetSdk: number | null = null;

  const permissions = new Set<string>();
  const permissionDeclarations = new Set<string>();
  const activities = new Set<string>();
  const services = new Set<string>();
  const receivers = new Set<string>();
  const providers = new Set<string>();
  const exportedComponents: ExportedComponentInfo[] = [];
  const seenExported = new Set<string>();

  const elementStack: ElementFrame[] = [];
  let cursor = headerSize;

  while (cursor + 8 <= fileSize) {
    const chunkType = buffer.readUInt16LE(cursor);
    const chunkHeaderSize = buffer.readUInt16LE(cursor + 2);
    const chunkSize = buffer.readUInt32LE(cursor + 4);

    if (chunkSize < 8 || chunkHeaderSize < 8 || cursor + chunkSize > fileSize) {
      throw new AxmlParseError(
        `Corrupted AXML chunk at offset ${cursor} (type=0x${chunkType.toString(16)}).`,
      );
    }

    if (chunkType === RES_STRING_POOL_TYPE) {
      strings = parseStringPool(buffer, cursor, chunkSize);
    } else if (chunkType === RES_XML_RESOURCE_MAP_TYPE) {
      const count = Math.floor((chunkSize - chunkHeaderSize) / 4);
      const mapStart = cursor + chunkHeaderSize;
      resourceMap = [];
      for (let i = 0; i < count; i++) {
        resourceMap.push(buffer.readUInt32LE(mapStart + i * 4));
      }
    } else if (chunkType === RES_XML_START_ELEMENT_TYPE) {
      if (chunkSize < 36) {
        throw new AxmlParseError('Truncated AXML StartElement chunk.');
      }

      const nameIdx = buffer.readInt32LE(cursor + 20);
      const attrStartOffset = buffer.readUInt16LE(cursor + 24);
      const attrSize = buffer.readUInt16LE(cursor + 26);
      const attrCount = buffer.readUInt16LE(cursor + 28);

      const elementName = nameIdx >= 0 && nameIdx < strings.length ? strings[nameIdx] : '';
      const attrsBase = cursor + 16 + attrStartOffset;

      if (attrSize < 20 && attrCount > 0) {
        throw new AxmlParseError('Invalid AXML attribute record size.');
      }

      const attributes: Record<string, string | number | boolean> = {};

      for (let i = 0; i < attrCount; i++) {
        const attrOffset = attrsBase + i * attrSize;
        if (attrOffset + 20 > cursor + chunkSize) {
          throw new AxmlParseError(`AXML attribute ${i} extends past element chunk bounds.`);
        }

        const attrNameIdx = buffer.readInt32LE(attrOffset + 4);
        const rawValueIdx = buffer.readInt32LE(attrOffset + 8);
        const valueType = buffer.readUInt8(attrOffset + 15);
        const valueData = buffer.readInt32LE(attrOffset + 16);

        let attrName =
          attrNameIdx >= 0 && attrNameIdx < strings.length ? strings[attrNameIdx] : '';

        if ((!attrName || attrName.length === 0) && attrNameIdx >= 0 && attrNameIdx < resourceMap.length) {
          attrName = ANDROID_ATTR_IDS[resourceMap[attrNameIdx]] ?? `attr_0x${resourceMap[attrNameIdx].toString(16)}`;
        }

        if (!attrName) continue;

        let parsedValue: string | number | boolean | null = null;
        if (valueType === TYPE_STRING) {
          if (rawValueIdx >= 0 && rawValueIdx < strings.length) {
            parsedValue = strings[rawValueIdx];
          } else if (valueData >= 0 && valueData < strings.length) {
            parsedValue = strings[valueData];
          }
        } else if (valueType === TYPE_INT_DEC) {
          parsedValue = valueData;
        } else if (valueType === TYPE_INT_HEX) {
          parsedValue = `0x${(valueData >>> 0).toString(16)}`;
        } else if (valueType === TYPE_INT_BOOLEAN) {
          parsedValue = valueData !== 0;
        } else if (valueType === TYPE_REFERENCE) {
          parsedValue = `@0x${(valueData >>> 0).toString(16)}`;
        } else if (rawValueIdx >= 0 && rawValueIdx < strings.length) {
          parsedValue = strings[rawValueIdx];
        } else {
          parsedValue = valueData;
        }

        if (parsedValue !== null) {
          attributes[attrName] = parsedValue;
        }
      }

      if (elementName === 'manifest') {
        if (typeof attributes.package === 'string') {
          packageName = attributes.package;
        }
        if (attributes.versionName !== undefined) {
          versionName = String(attributes.versionName);
        }
        if (attributes.versionCode !== undefined) {
          versionCode = String(attributes.versionCode);
        }
      } else if (elementName === 'uses-sdk') {
        if (typeof attributes.minSdkVersion === 'number') {
          minSdk = attributes.minSdkVersion;
        }
        if (typeof attributes.targetSdkVersion === 'number') {
          targetSdk = attributes.targetSdkVersion;
        }
      } else if (
        elementName === 'uses-permission' ||
        elementName === 'uses-permission-sdk-23'
      ) {
        if (typeof attributes.name === 'string' && attributes.name.trim().length > 0) {
          permissions.add(attributes.name.trim());
        }
      } else if (elementName === 'permission') {
        if (typeof attributes.name === 'string' && attributes.name.trim().length > 0) {
          permissionDeclarations.add(attributes.name.trim());
        }
      } else if (elementName === 'intent-filter' && elementStack.length > 0) {
        elementStack[elementStack.length - 1].hasIntentFilter = true;
      }

      elementStack.push({
        name: elementName,
        attributes,
        hasIntentFilter: false,
      });
    } else if (chunkType === RES_XML_END_ELEMENT_TYPE) {
      const frame = elementStack.pop();
      if (frame) {
        const componentMap: Record<string, ExportedComponentInfo['type']> = {
          activity: 'activity',
          'activity-alias': 'activity',
          service: 'service',
          receiver: 'receiver',
          provider: 'provider',
        };
        const compType = componentMap[frame.name];
        if (compType && typeof frame.attributes.name === 'string') {
          const fqcn = resolveComponentClassName(frame.attributes.name, packageName);
          if (compType === 'activity') activities.add(fqcn);
          if (compType === 'service') services.add(fqcn);
          if (compType === 'receiver') receivers.add(fqcn);
          if (compType === 'provider') providers.add(fqcn);

          const explicitExported = frame.attributes.exported;
          const compPermission =
            typeof frame.attributes.permission === 'string'
              ? frame.attributes.permission
              : undefined;
          const exportKey = `${compType}:${fqcn}`;

          if (explicitExported === true && !seenExported.has(exportKey)) {
            seenExported.add(exportKey);
            exportedComponents.push({
              type: compType,
              name: fqcn,
              reason: 'explicit_exported_true',
              ...(compPermission ? { permission: compPermission } : {}),
            });
          } else if (
            explicitExported === undefined &&
            frame.hasIntentFilter &&
            !seenExported.has(exportKey)
          ) {
            seenExported.add(exportKey);
            exportedComponents.push({
              type: compType,
              name: fqcn,
              reason: 'implicit_intent_filter',
              ...(compPermission ? { permission: compPermission } : {}),
            });
          }
        }
      }
    }

    cursor += chunkSize;
  }

  if (!packageName) {
    warnings.push('Manifest parsed but <manifest package="..."> attribute was not found.');
  }

  if (versionName === null && versionCode === null) {
    warnings.push('Version metadata (versionName/versionCode) was absent or encoded as resource references.');
  }

  return {
    package_name: packageName,
    version_name: versionName,
    version_code: versionCode,
    min_sdk: minSdk,
    target_sdk: targetSdk,
    permissions: Array.from(permissions),
    permission_declarations: Array.from(permissionDeclarations),
    activities: Array.from(activities),
    services: Array.from(services),
    receivers: Array.from(receivers),
    providers: Array.from(providers),
    exported_components: exportedComponents,
    warnings,
  };
}
