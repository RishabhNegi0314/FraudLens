import {
  ML_FEATURE_DEFINITIONS,
  ML_FEATURE_SCHEMA_VERSION,
  type MlFeatureVectorOutput,
} from './featureExtractor';

export class IncompatibleFeatureSchemaError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 422) {
    super(message);
    this.name = 'IncompatibleFeatureSchemaError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export function validateFeatureVectorInput(
  input: {
    feature_schema_version: string;
    features: number[];
    feature_names?: string[];
  },
  expectedSchemaVersion: string = ML_FEATURE_SCHEMA_VERSION,
): number[] {
  if (!input || typeof input !== 'object') {
    throw new IncompatibleFeatureSchemaError(
      'INVALID_FEATURE_PAYLOAD',
      'Feature vector payload must be an object.',
    );
  }

  if (input.feature_schema_version !== expectedSchemaVersion) {
    throw new IncompatibleFeatureSchemaError(
      'INCOMPATIBLE_FEATURE_SCHEMA',
      `Feature schema version "${String(input.feature_schema_version)}" is incompatible with expected version "${expectedSchemaVersion}". Refusing inference.`,
    );
  }

  if (!Array.isArray(input.features)) {
    throw new IncompatibleFeatureSchemaError(
      'INVALID_FEATURE_VECTOR',
      'Feature vector "features" must be an array.',
    );
  }

  if (input.features.length !== ML_FEATURE_DEFINITIONS.length) {
    throw new IncompatibleFeatureSchemaError(
      'FEATURE_LENGTH_MISMATCH',
      `Expected ${ML_FEATURE_DEFINITIONS.length} ordered features, received ${input.features.length}.`,
    );
  }

  if (Array.isArray(input.feature_names)) {
    if (input.feature_names.length !== ML_FEATURE_DEFINITIONS.length) {
      throw new IncompatibleFeatureSchemaError(
        'FEATURE_NAME_COUNT_MISMATCH',
        `Expected ${ML_FEATURE_DEFINITIONS.length} feature names, received ${input.feature_names.length}.`,
      );
    }
    for (let i = 0; i < ML_FEATURE_DEFINITIONS.length; i++) {
      if (input.feature_names[i] !== ML_FEATURE_DEFINITIONS[i].name) {
        throw new IncompatibleFeatureSchemaError(
          'FEATURE_ORDER_MISMATCH',
          `Feature name mismatch at index ${i}: expected "${ML_FEATURE_DEFINITIONS[i].name}", got "${String(input.feature_names[i])}".`,
        );
      }
    }
  }

  const validated: number[] = [];
  for (let i = 0; i < ML_FEATURE_DEFINITIONS.length; i++) {
    const def = ML_FEATURE_DEFINITIONS[i];
    const val = input.features[i];

    if (typeof val !== 'number' || !Number.isFinite(val)) {
      throw new IncompatibleFeatureSchemaError(
        'INVALID_FEATURE_VALUE',
        `Feature "${def.name}" at index ${i} must be a finite number; got ${String(val)}.`,
      );
    }

    if (def.type === 'binary' && val !== 0 && val !== 1) {
      throw new IncompatibleFeatureSchemaError(
        'INVALID_BINARY_FEATURE',
        `Binary feature "${def.name}" at index ${i} must be 0 or 1; got ${val}.`,
      );
    }

    if (def.name === 'mean_evidence_confidence' || def.name === 'max_evidence_confidence') {
      if (val < 0 || val > 1) {
        throw new IncompatibleFeatureSchemaError(
          'INVALID_CONFIDENCE_FEATURE',
          `Confidence feature "${def.name}" must be within [0, 1]; got ${val}.`,
        );
      }
    } else if (def.name === 'target_sdk_version') {
      if (val !== -1 && (val < 1 || !Number.isInteger(val))) {
        throw new IncompatibleFeatureSchemaError(
          'INVALID_TARGET_SDK_FEATURE',
          `Feature "target_sdk_version" must be -1 (missing) or a positive integer; got ${val}.`,
        );
      }
    } else if (def.type === 'integer') {
      if (val < 0 || !Number.isInteger(val)) {
        throw new IncompatibleFeatureSchemaError(
          'INVALID_INTEGER_FEATURE',
          `Integer feature "${def.name}" must be a non-negative integer; got ${val}.`,
        );
      }
    }

    validated.push(val);
  }

  return validated;
}
