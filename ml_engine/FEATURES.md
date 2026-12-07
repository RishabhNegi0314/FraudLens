# FraudLens ML Feature Schema v4.0 Documentation

This document defines the exact deterministic 24-feature numerical input vector extracted by `ml_engine/featureExtractor.ts` from Stage 4 `NormalizedEvidenceBundle` records (`schema_version = "4.0"`). Training and inference share the exact same feature definition, ordering, and validation logic (`ml_engine/featureValidator.ts`).

## Missing-Value Policy
- All missing count, binary, and confidence features default deterministically to `0`.
- `target_sdk_version` (index `23`) defaults to `-1` when manifest SDK parsing is unavailable or unpopulated.
- Any feature vector with length != `24`, mismatched `feature_schema_version` (`!== "4.0"`), mismatched `feature_names` ordering, or non-finite numeric values (`NaN`, `Infinity`) is rejected by `validateFeatureVectorInput()`.

## Ordered Feature Definitions

| Index | Feature Name | Type | Range / Missing | Semantic Origin in Stage 4 Normalized Evidence |
| ---: | --- | --- | --- | --- |
| 0 | `total_normalized_evidence` | `integer` | `>= 0` (missing: `0`) | Total deduplicated normalized evidence items in `bundle.total_normalized_evidence`. |
| 1 | `severity_critical_count` | `integer` | `>= 0` (missing: `0`) | Count of normalized evidence records with `severity = "critical"`. |
| 2 | `severity_high_count` | `integer` | `>= 0` (missing: `0`) | Count of normalized evidence records with `severity = "high"`. |
| 3 | `severity_medium_count` | `integer` | `>= 0` (missing: `0`) | Count of normalized evidence records with `severity = "medium"`. |
| 4 | `severity_low_count` | `integer` | `>= 0` (missing: `0`) | Count of normalized evidence records with `severity = "low"`. |
| 5 | `severity_info_count` | `integer` | `>= 0` (missing: `0`) | Count of normalized evidence records with `severity = "info"`. |
| 6 | `source_apk_extraction_count` | `integer` | `>= 0` (missing: `0`) | Count of normalized records with `source_type = "apk_extraction"`. |
| 7 | `source_static_analysis_count` | `integer` | `>= 0` (missing: `0`) | Count of normalized records with `source_type = "static_analysis"`. |
| 8 | `source_dynamic_analysis_count` | `integer` | `>= 0` (missing: `0`) | Count of normalized records with `source_type = "dynamic_analysis"`. |
| 9 | `source_external_threat_intel_count` | `integer` | `>= 0` (missing: `0`) | Count of normalized records with `source_type = "external_threat_intelligence"`. |
| 10 | `epistemic_static_indicator_count` | `integer` | `>= 0` (missing: `0`) | Count of normalized records with `epistemic_status = "static_indicator"`. |
| 11 | `epistemic_heuristic_suspicion_count` | `integer` | `>= 0` (missing: `0`) | Count of normalized records with `epistemic_status = "heuristic_suspicion"`. |
| 12 | `epistemic_observed_behaviour_count` | `integer` | `>= 0` (missing: `0`) | Count of normalized records with `epistemic_status = "observed_behaviour"`. |
| 13 | `correlation_records_count` | `integer` | `>= 0` (missing: `0`) | Count of cross-signal correlation records (`bundle.correlation_records_count`). |
| 14 | `mean_evidence_confidence` | `float` | `[0.0, 1.0]` (missing: `0`) | Arithmetic mean of observational `confidence` across normalized evidence items. |
| 15 | `max_evidence_confidence` | `float` | `[0.0, 1.0]` (missing: `0`) | Maximum observational `confidence` across normalized evidence items. |
| 16 | `has_sms_capability_evidence` | `binary` | `{0, 1}` (missing: `0`) | `1` if SMS permission, DEX `SmsManager`, or runtime SMS activity is present. |
| 17 | `has_accessibility_evidence` | `binary` | `{0, 1}` (missing: `0`) | `1` if AccessibilityService permission, DEX symbol, or dynamic event is present. |
| 18 | `has_dynamic_code_loading_evidence` | `binary` | `{0, 1}` (missing: `0`) | `1` if `DexClassLoader` / `PathClassLoader` / dynamic DEX loading evidence exists. |
| 19 | `has_reflection_evidence` | `binary` | `{0, 1}` (missing: `0`) | `1` if Java reflection indicators (`Method.invoke`, `Class.forName`) are present. |
| 20 | `has_unprotected_ipc_exposure` | `binary` | `{0, 1}` (missing: `0`) | `1` if unprotected exported service/receiver/provider evidence is present. |
| 21 | `has_ip_or_onion_url_evidence` | `binary` | `{0, 1}` (missing: `0`) | `1` if hardcoded IPv4 literal URLs or `.onion` endpoints are present. |
| 22 | `dynamic_analysis_available` | `binary` | `{0, 1}` (missing: `0`) | `1` if imported dynamic analysis observations exist in the bundle. |
| 23 | `target_sdk_version` | `integer` | `>= 1` or `-1` (missing: `-1`) | Manifest `targetSdkVersion` integer, or `-1` when unavailable. |

## Known Limitations of the 24-Feature Representation
1. **No Control-Flow or Call-Graph Topology**: Binary indicators reflect presence in normalized static/dynamic evidence, not whether an API call path is reachable from user-triggered entry points.
2. **Third-Party SDK Attribution Blindness**: Legitimate commercial apps bundling analytics, crash reporting, or ad SDKs may trigger `has_reflection_evidence`, `has_dynamic_code_loading_evidence` (multidex), or `has_sms_capability_evidence` (OTP verification).
3. **Summary Counts vs. Granular Opcodes**: Does not capture Dalvik opcode n-grams, raw certificate reputation, or temporal syscall sequences present in full raw APK datasets like Drebin or CICMalDroid 2020.
