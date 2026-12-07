::: {align="center"}
# FraudLens

### Android APK Security Analysis & Malware Risk Assessment

**Extract. Analyze. Correlate. Explain.**

FraudLens is a research-oriented Android APK analysis platform that
combines APK metadata extraction, static analysis, optional imported
dynamic-analysis reports, normalized evidence, Random Forest
classification, and a planned Retrieval-Augmented Generation (RAG)
threat-intelligence layer.
:::

------------------------------------------------------------------------

> \[!IMPORTANT\] **Research prototype --- not production-validated.**
> The current Random Forest model was trained using an explicitly
> experimental benchmark dataset. Its reported 100% result on a
> 37-sample held-out split must not be interpreted as 100% real-world
> malware-detection accuracy. Real-world dataset validation and the
> complete RAG retrieval pipeline are ongoing work.

## Contents

-   [Overview](#overview)
-   [Key capabilities](#key-capabilities)
-   [Architecture](#architecture)
-   [Analysis workflow](#analysis-workflow)
-   [Machine-learning model](#machine-learning-model)
-   [RAG and threat intelligence](#rag-and-threat-intelligence)
-   [Technology stack](#technology-stack)
-   [Project structure](#project-structure)
-   [Getting started](#getting-started)
-   [API overview](#api-overview)
-   [Testing](#testing)
-   [Roadmap](#roadmap)
-   [Security considerations](#security-considerations)
-   [Datasets and references](#datasets-and-references)
-   [Limitations](#limitations)

## Overview

Android applications can request sensitive permissions, expose
components, communicate with remote endpoints, load code dynamically, or
use APIs associated with risky behavior. A single indicator rarely
proves malicious intent.

FraudLens brings multiple sources of evidence into one analysis
workflow. It aims to help users and security analysts inspect an APK,
understand why an indicator was raised, and distinguish observed facts
from heuristics and model predictions.

### Key capabilities

-   **APK extraction:** package metadata, Android manifest information,
    permissions, components, DEX indicators, URLs, native libraries,
    assets, and signing metadata.
-   **Static analysis:** permission intelligence, sensitive API
    references, exported component exposure, URL/domain heuristics,
    obfuscation indicators, and cross-signal correlations.
-   **Dynamic-report import:** validated JSON observations from external
    tools such as MobSF or an Android sandbox.
-   **Evidence normalization:** versioned evidence records, provenance,
    deterministic deduplication, validation warnings, and cross-layer
    links.
-   **Machine learning:** a Random Forest classifier using a versioned
    24-feature vector.
-   **Threat-intelligence context:** structured RAG query generation is
    implemented; embedding-based retrieval and the complete RAG pipeline
    are planned.
-   **Analyst dashboard:** scan history, extraction reports, analysis
    results, evidence details, and model information.

## Architecture

``` mermaid
flowchart TD
    A[APK Upload] --> B[APK Extraction]
    B --> C[Static Analysis]
    B --> D[Extracted Metadata]
    E[Optional Imported Dynamic Report] --> F[Evidence Normalization]
    C --> F
    D --> F
    F --> G[Versioned Evidence Schema v4.0]
    G --> H[24-Feature Extraction]
    H --> I[Random Forest Classification]
    G --> J[Structured RAG Query Builder]
    J --> K[Threat-Intelligence Retrieval - Planned]
    I --> L[Analyst Dashboard]
    K --> L
    G --> L
```

### Evidence principles

FraudLens keeps different kinds of information separate:

  -----------------------------------------------------------------------
  Evidence type                       Meaning
  ----------------------------------- -----------------------------------
  `static_indicator`                  A property or reference found
                                      through static inspection

  `heuristic_suspicion`               A rule-based suspicion or
                                      correlation

  `observed_behaviour`                Behavior reported by a
                                      dynamic-analysis source

  `external_threat_intelligence`      A match supported by an external
                                      intelligence source
  -----------------------------------------------------------------------

A permission declaration does not prove that the permission was granted
or used. A DEX API reference does not prove that the code path executed.
Imported dynamic observations retain their source and provenance.

## Analysis workflow

1.  **Upload:** submit an APK for inspection.
2.  **Extract:** inspect the archive, manifest, DEX files, resources,
    native libraries, and metadata.
3.  **Analyze statically:** identify permissions, sensitive API
    references, exposed components, URL patterns, obfuscation, and
    correlated indicators.
4.  **Import dynamic evidence (optional):** provide a supported JSON
    report from an external analysis environment.
5.  **Normalize evidence:** validate records, preserve source
    references, deduplicate exact records, and link related findings.
6.  **Generate ML features:** derive the ordered FraudLens v4.0 feature
    vector.
7.  **Classify:** run the registered Random Forest model when a
    compatible model and feature vector are available.
8.  **Review:** inspect the prediction together with the underlying
    evidence and known limitations.

## Machine-learning model

FraudLens includes a custom Random Forest implementation. The reported
implementation includes:

-   Bootstrap sampling.
-   CART decision trees.
-   Random feature subspacing (`mtry`).
-   Class-weighted Gini split selection.
-   Mean Decrease in Impurity (MDI) feature importance.
-   Validation-based hyperparameter selection.
-   Held-out evaluation.
-   Versioned model artifacts and SQLite model registration.

### Experimental benchmark result

The current experimental benchmark report recorded:

  Metric / property            Reported value
  -------------------------- ----------------
  Raw records                             178
  Exact duplicates removed                  6
  Unique records                          172
  Family groups                            16
  Training records                        102
  Validation records                       33
  Held-out test records                    37
  Test true negatives                      24
  Test false positives                      0
  Test false negatives                      0
  Test true positives                      13
  Test accuracy                          100%

These results describe one experimental split only. The benchmark is
explicitly marked as synthetic/experimental and is not a substitute for
evaluation on independently labelled real-world APKs. A small test set
can produce unstable metrics, and feature/label leakage must be ruled
out before making generalization claims.

**Do not describe this model as production-validated.** See
[Limitations](#limitations) and the [Roadmap](#roadmap).

## RAG and threat intelligence

The current implementation includes a deterministic context builder that
creates structured threat-intelligence queries from normalized evidence.

The complete RAG system is planned to add:

1.  Ingestion of approved mobile-security and threat-intelligence
    sources.
2.  Document parsing, chunking, and metadata preservation.
3.  Embedding generation.
4.  Vector indexing and retrieval.
5.  Evidence-driven context selection.
6.  Grounded explanations with source citations.
7.  Retrieval and answer-quality evaluation.

Potential reference sources include MITRE ATT&CK Mobile, Android
Security documentation, and OWASP Mobile Application Security.

RAG should provide context for findings, not manufacture evidence about
an individual APK or silently override the ML prediction.

## Technology stack

  -----------------------------------------------------------------------
  Layer                               Technology
  ----------------------------------- -----------------------------------
  Frontend                            React, TypeScript, Vite, Tailwind
                                      CSS

  Backend                             Node.js, Express, TypeScript

  Database                            SQLite (`node:sqlite`)

  APK analysis                        Custom TypeScript extraction and
                                      static-analysis modules

  Machine learning                    Custom Random Forest implementation

  AI integration                      Gemini integration where
                                      configured; full RAG pipeline
                                      planned
  -----------------------------------------------------------------------

Check `package.json` and the lockfile for the exact dependency versions
used by your checkout.

## Project structure

``` text
.
├── apk_analyzer/
│   ├── static/
│   └── dynamic/
├── backend/
│   └── routes/
├── database/
├── frontend/
│   └── components/
├── ml_engine/
├── models/
├── rag_engine/
├── tests/
├── threat_intelligence/
├── server.ts
├── package.json
└── README.md
```

## Getting started

### Prerequisites

-   Node.js version compatible with the project's `node:sqlite` usage.
-   npm.
-   Git.

### 1. Clone the repository

``` bash
git clone https://github.com/<your-username>/<your-repository>.git
cd <your-repository>
```

Replace the URL with your actual GitHub repository URL.

### 2. Install dependencies

``` bash
npm install
```

### 3. Configure environment variables

If you are using features that require Gemini, configure the API key on
the server:

``` env
GEMINI_API_KEY=your_gemini_api_key
```

Keep secrets in a local `.env` file or your deployment platform's secret
manager. Do not commit API keys or credentials.

### 4. Start FraudLens

``` bash
npm run dev
```

The development server is configured to use port `3000` in the reported
implementation.

-   Dashboard: http://localhost:3000
-   Health check: http://localhost:3000/api/health
-   Scan history API: http://localhost:3000/api/scans

Confirm the scripts and port in your current checkout if they differ.

## API overview

The following endpoints were reported as implemented during development.
Refer to the route definitions for the exact payload schemas and current
behavior.

  -------------------------------------------------------------------------------------
  Method                  Endpoint                              Purpose
  ----------------------- ------------------------------------- -----------------------
  `GET`                   `/api/health`                         Server, database, and
                                                                subsystem health

  `GET`                   `/api/scans`                          List persisted scans

  `POST`                  `/api/scans/upload`                   Upload and extract an
                                                                APK

  `POST`                  `/api/scans/:scanId/analyze`          Run static analysis

  `POST`                  `/api/scans/:scanId/dynamic-report`   Import a
                                                                dynamic-analysis JSON
                                                                report

  `GET`                   `/api/scans/:scanId/analysis`         Retrieve analysis
                                                                results

  `GET`                   `/api/scans/:scanId/evidence`         Retrieve normalized
                                                                evidence

  `GET`                   `/api/scans/:scanId/features`         Retrieve the ML feature
                                                                vector

  `GET`                   `/api/scans/:scanId/rag-queries`      Retrieve generated RAG
                                                                queries

  `GET`                   `/api/ml/model`                       Retrieve active model
                                                                status
  -------------------------------------------------------------------------------------

Check `backend/routes/` for the current ML prediction endpoint and
request format.

## Testing

The development reports describe automated tests across Stages 1--5,
TypeScript checks, production builds, and browser/API verification.

Run the test files available in your checkout. For example:

``` bash
npx --yes tsx --test tests/stage1.test.ts tests/stage2.test.ts tests/stage3.test.ts tests/stage4.test.ts tests/stage5.test.ts
```

Run the TypeScript check:

``` bash
npm run lint
```

Run the production build using the build script configured in
`package.json`.

Only report tests as passing when they have been executed against the
code revision being documented.

## Roadmap

-   [x] Project foundation, dashboard, API, and SQLite persistence
-   [x] APK upload and extraction pipeline
-   [x] Static analysis and dynamic-report import
-   [x] Evidence normalization and 24-feature extraction
-   [x] Experimental Random Forest training and inference
-   [ ] Acquire and validate independently labelled real-world APK
    datasets
-   [ ] Perform family-aware and temporal model evaluation
-   [ ] Implement threat-intelligence ingestion and embedding generation
-   [ ] Implement vector retrieval and cited RAG explanations
-   [ ] Add isolated, reproducible dynamic APK execution
-   [ ] Add production authentication, authorization, monitoring, and
    operational hardening

## Security considerations

APK files are untrusted input. A production deployment should:

-   Never execute uploaded APKs on the main application server.
-   Use isolated, disposable environments for dynamic analysis.
-   Enforce upload-size limits, timeouts, and resource limits.
-   Validate archive entries and parsing boundaries.
-   Store temporary files safely and clean them up.
-   Keep API keys server-side.
-   Restrict access to uploaded APKs and analysis reports.
-   Maintain audit logs and secure database backups.
-   Follow dataset licenses and sample redistribution restrictions.

FraudLens is an analysis aid, not a guarantee that an APK is safe or
malicious.

## Datasets and references

Potential sources for real-world research and validation (subject to
access and license terms):

-   [LAMDA](https://iqsec-lab.github.io/LAMDA/)
-   [CICMalDroid
    2020](https://www.unb.ca/cic/datasets/maldroid-2020.html)
-   [Drebin](https://www.sec.cs.tu-bs.de/~danarp/drebin/)
-   [AndroZoo](https://androzoo.uni.lu/)

Security references:

-   [MITRE ATT&CK Mobile](https://attack.mitre.org/matrices/mobile/)
-   [Android Security](https://source.android.com/docs/security)
-   [OWASP Mobile Application Security](https://mas.owasp.org/)

Check each source's current access conditions, permitted uses, and
redistribution restrictions before downloading or using APK samples.

## Limitations

-   Static analysis identifies indicators and potential capabilities; it
    does not prove runtime behavior.
-   Dynamic analysis depends on reports imported from external tools
    unless a sandbox is separately configured.
-   Signing metadata inspection does not equal full cryptographic APK
    signature verification.
-   The current ML benchmark is experimental and has not established
    real-world generalization.
-   Dataset labels may be incomplete, noisy, or inconsistent.
-   The complete embedding-based RAG retrieval pipeline is not yet
    verified as implemented.
-   A malicious/benign prediction should be reviewed alongside evidence
    and uncertainty.

------------------------------------------------------------------------

::: {align="center"}
**FraudLens --- Evidence-backed Android APK analysis**

Built as an evolving research project.
:::
