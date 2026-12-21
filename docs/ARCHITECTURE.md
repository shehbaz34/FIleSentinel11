# FileGuard AI — Architecture

FileGuard AI is a localhost web application: a React single-page app talks to a FastAPI backend
over a JSON REST API. Uploaded files are analysed statically in an isolated worker process; nothing
is executed, installed, rendered or sent to external services.

## 1. System architecture

```mermaid
flowchart TB
  subgraph Browser["Browser (React 19 + Vite + Tailwind)"]
    UI[Pages: Home · Scanner · Results · Sanitizer · APK · Scam · Dashboard · History · Models]
  end
  subgraph Backend["FastAPI backend (127.0.0.1:8000)"]
    API[REST API<br/>/api/scans · /api/sanitize · /api/text · /api/apk · /api/reports · /api/models]
    SEC[Security layer<br/>trusted hosts · CORS · CSP headers · rate limit · size limit]
    SVC[Scan service<br/>thread pool, progress stages]
    HYB[Hybrid detection<br/>ML + YARA + structure → risk score]
    REP[ReportLab PDF reports]
    DB[(SQLite<br/>scans · sanitization_records · model_evaluations)]
  end
  subgraph Worker["Isolated worker process (spawned per job)"]
    DET[File-type detection<br/>magic bytes]
    AN[Analyzers: PDF · APK · EXE · TXT · DOCX · ZIP · EML]
    YARA[YARA engine · 16 rules]
    SAN[PDF sanitizer]
  end
  ML[(trained_models/<br/>model.joblib + metadata.json)]
  TMP[(tmp_uploads/ · sanitized_outputs/<br/>random names, auto-deleted)]

  UI -- "fetch /api (Vite proxy)" --> SEC --> API
  API --> SVC --> Worker
  SVC --> HYB --> ML
  API --> REP
  API --> DB
  SVC --> DB
  SVC --> TMP
  SAN --> TMP
```

The worker is a `multiprocessing` **spawn** process with sockets disabled, a hard timeout (killed
when exceeded), and below-normal CPU priority. A crash or hang in a parser (pikepdf, Androguard,
pefile, oletools) therefore cannot take down the server; the scan is reported as *Inconclusive*.

## 2. Data-flow diagram (level 1)

```mermaid
flowchart LR
  U([User]) -- file / text --> P1[1. Validate upload<br/>size · empty · type by content]
  P1 -- temp file (random name) --> P2[2. Static analysis<br/>isolated worker]
  P2 -- indicators, features, metadata --> P3[3. Hybrid detection<br/>YARA + ML + structure]
  P3 -- risk, explanations --> P4[4. Store result]
  P4 --> D1[(SQLite)]
  P1 -.-> D2[(Temp storage)]
  D2 -- deleted after scan<br/>PDFs kept 15 min for sanitization --> X((secure delete))
  D1 --> P5[5. Present result / report]
  P5 --> U
  U -- sanitize request --> P6[6. Sanitize PDF<br/>new copy, rescan]
  D2 --> P6 --> D3[(Sanitized outputs<br/>60 min)] --> U
```

## 3. Use cases

```mermaid
flowchart LR
  user([User])
  user --> UC1((Scan a file))
  user --> UC2((View explained result))
  user --> UC3((Download PDF report))
  user --> UC4((Sanitize a PDF))
  user --> UC5((Check APK permissions in context))
  user --> UC6((Check a message for scams))
  user --> UC7((Browse history / dashboard))
  user --> UC8((View model performance))
  user --> UC9((Delete history))
  UC1 -. includes .-> UC2
  UC4 -. requires .-> UC1
  UC5 -. extends .-> UC1
```

## 4. Scan sequence

```mermaid
sequenceDiagram
  participant B as Browser
  participant A as FastAPI
  participant S as Scan service
  participant W as Worker process
  participant H as Hybrid detection
  participant D as SQLite
  B->>A: POST /api/scans (multipart)
  A->>A: stream to temp file, SHA-256, size limit, detect type
  A->>D: insert Scan(status=queued)
  A-->>B: 202 {id}
  A->>S: submit(id)
  loop progress
    B->>A: GET /api/scans/{id}/progress
    A-->>B: stage, percent
  end
  S->>W: analyze(path, format) [timeout]
  W-->>S: indicators, features, YARA matches
  S->>H: evaluate(analysis)
  H-->>S: risk score, ML + SHAP, recommendations
  S->>D: update Scan(status=complete, result)
  S->>S: delete temp file (keep PDFs 15 min)
  B->>A: GET /api/scans/{id}
  A-->>B: full result
```

## 5. Database schema

```mermaid
erDiagram
  SCAN ||--o{ SANITIZATION_RECORD : "has"
  SCAN {
    string id PK "random hex"
    string filename "display-safe"
    string declared_extension
    string file_format "detected by content"
    int file_size
    string sha256
    datetime scan_date
    string status "queued|running|complete|failed"
    string stage
    string error
    string classification "Low Risk|Suspicious|High Risk|Inconclusive"
    float risk_score
    json indicators
    json result "full analysis"
    string model_version
    int scan_duration_ms
    string source "upload|text"
    string temp_file "PDFs only, private"
  }
  SANITIZATION_RECORD {
    string id PK
    string scan_id FK
    json options
    string status "success|partial|failed"
    float original_score
    string original_classification
    float sanitized_score
    string sanitized_classification
    json removed
    json details
    string output_name "random"
    string sanitized_sha256
  }
  MODEL_EVALUATION {
    int id PK
    string model_key "pdf|apk|exe|text"
    string algorithm
    string version
    json metrics
    datetime created_at
  }
```

Uploaded file contents are **not** stored in the database. Temp files are kept only while a scan
runs (PDFs: 15 minutes, so they can be sanitized) and are removed by a cleanup thread every 5 minutes.

## 6. Module layout

| Path | Responsibility |
|---|---|
| `backend/app/main.py` | App factory, middleware, cleanup thread, routers |
| `backend/app/core/` | File-type detection, secure storage, rate limiting |
| `backend/app/analyzers/` | One analyzer per format; `worker.py` isolation; `nested.py` recursion |
| `backend/app/detection/` | YARA rules/engine, risk scoring, hybrid evaluation, recommendations |
| `backend/app/ml/` | Model registry, SHAP explanations, shared feature definitions |
| `backend/app/contextual/` | APK permission knowledge base and category logic |
| `backend/app/sanitization/` | PDF sanitizer |
| `backend/app/services/` | Background scan orchestration |
| `backend/app/reports/` | PDF report generation |
| `machine_learning/` | Training pipelines and evaluation scripts |
| `frontend/src/` | React pages, components, typed API client |

## 7. Security design

| Threat | Control |
|---|---|
| Executing malicious content | Static analysis only; no rendering, no execution, no installation |
| Parser exploits / hangs | Isolated spawn process, network disabled, timeout + kill, low priority |
| Oversized uploads | Streaming upload with a 50 MB cap (413) |
| Zip bombs / nested archives | Member count, total size, per-member size, compression ratio and depth limits |
| Zip Slip / path traversal | Members never extracted with their own names; random temp names only |
| Disguised files | Type detected from content; extension mismatch reported |
| XML attacks in DOCX | No XML parser on untrusted XML (bounded regex scanning; parts capped at 20 MB) |
| Data leakage | No external services; URLs extracted but never visited; temp files auto-deleted |
| DNS rebinding / foreign sites | Trusted-host allow-list, strict CORS, localhost binding |
| XSS / clickjacking | CSP, `X-Frame-Options: DENY`, `nosniff`; React escapes all content |
| Abuse | Per-client rate limit on upload, analysis, sanitize and reload endpoints |
| Misleading results | Untrained models shown as unavailable; incomplete analysis → Inconclusive; low risk never presented as safe |
