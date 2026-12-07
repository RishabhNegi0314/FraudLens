# FraudLens Stage 5 — Android Malware Dataset Investigation

## 1. External Dataset Survey

| Dataset | Source & Format | Licensing / Access | Labels | Compatibility with FraudLens Schema v4.0 |
| --- | --- | --- | --- | --- |
| **Drebin** (Arp et al., NDSS 2014) | TU Braunschweig; sparse feature text vectors & SHA-256 lists (5,560 malware across 179 families + 123,453 benign apps). | Institutional/research access agreement required; not bundled on disk. | Binary (`malware` / `benign`) + malware family names. | **Partial**: Manifest permissions, API symbols, network addresses, and component counts map to FraudLens binary/count indicators. **Unmappable**: raw `hardware_feature`, `intent_action` string bags, and exact Drebin family signatures without APK binaries. |
| **CICMalDroid 2020** (Mahdavifar et al., UNB CIC) | University of New Brunswick; 17,341 APKs + CSV dynamic/static behavioral feature sets (470+ features). | CC BY 4.0 / academic attribution; full archives (>50 GB) not present on disk. | 5 classes (`Adware`, `Banking`, `SMS`, `Riskware`, `Benign`), collapsible to binary. | **Partial**: Dynamic network/file/SMS counts, `DexClassLoader`, and manifest permissions map via `adaptExternalDatasetRecords('cicmaldroid_v1')`. **Unmappable**: 139 Linux kernel syscall frequency histograms (`futex`, `ioctl`, `epoll_wait`) and binder transaction matrices. |
| **AndroZoo** (Allix et al., MSR) | University of Luxembourg; >24M APKs + CSV metadata (`sha256`, `vt_detection`, `pkg_name`, `dex_date`). | API key required via university registration; not available in offline container. | Continuous VirusTotal positive count (`vt_detection`), requiring explicit thresholding (`0` vs `>= N`). | **Requires full APK download + Stage 2–4 extraction**: CSV metadata alone does not include manifest permissions, DEX API indicators, or normalized evidence counts. |

## 2. Dataset Availability in Current Runtime
- No raw Drebin, CICMalDroid 2020, or AndroZoo APK/CSV files exist in this container environment.
- Therefore, FraudLens implements:
  1. **External Dataset Adapters** (`adaptExternalDatasetRecords` in `ml_engine/dataset.ts`) ready to ingest Drebin-style, CICMalDroid-style, or native FraudLens `v4.0` labeled CSV/JSON datasets when supplied.
  2. **Experimental Synthetic Benchmark (`fraudlens-experimental-benchmark-v1`)**: A reproducible, explicitly labeled experimental corpus (`is_synthetic_experimental = true`) combining real binary APK fixture extractions (processed end-to-end through Stages 2→4) with parameterized behavioral profiles across 16 distinct app families (10 Benign families including hard negatives such as OTP-autofill banking apps and local IoT controllers; 6 Malicious families).
- **Important Disclosure**: This experimental benchmark is **not** real-world wild malware telemetry and must never be reported as production-grade validation.

## 3. Leakage Prevention & Class Balance Policy
- **Deduplication**: Exact duplicates (matching sample key / feature hash) are removed prior to splitting.
- **Family-Group Stratification**: Samples are grouped by `family_group` so variants from the same app family never appear in both training and test splits.
- **Imbalance Handling**: Dataset maintains a realistic minority-malware ratio (~37% Malicious / ~63% Benign), and the Random Forest uses balanced class weights (`w_c = N / (2 * N_c)`) during Gini split evaluation.
