# Machine-learning methodology

FileGuard AI uses ML as **one evidence source** among several (YARA signatures, structural
analysis, URL/context heuristics). Every number reported in the app comes from a training run
on public data and is stored in `trained_models/<key>/metadata.json`. A model that has not been
trained is shown as **unavailable**; the rest of the pipeline keeps working without it.

## 1. Pipeline (identical for every format)

`machine_learning/common/trainer.py → train_and_select()`

```mermaid
flowchart LR
  A[Public dataset] --> B[Feature extraction<br/>backend/app/ml/features/*]
  B --> C[De-duplication<br/>drop exact duplicates and<br/>rows with conflicting labels]
  C --> D[Stratified split 70/15/15<br/>seed 42]
  D --> E[Train candidate algorithms<br/>on train split]
  E --> F[Select best by validation F1<br/>ties → lower false-positive rate]
  F --> G[Evaluate ONCE on test split]
  G --> H[Save model.joblib + metadata.json<br/>metrics, confusion matrix, comparison,<br/>inference time, SHAP background]
```

* **No leakage:** the test split is used once, after model selection. De-duplication happens
  before splitting, so the same sample cannot appear in both train and test.
* **One source of truth for features:** `backend/app/ml/features/` is imported both by the training
  scripts and by the live scanner, so training and inference compute features identically.
  Missing features are encoded as −1 in both.
* **Hardware:** XGBoost trains on the GPU (`device="cuda"`) when available, otherwise CPU. Inference
  is always CPU.
* **Decision threshold:** 0.5 on the positive-class probability (recorded in `metadata.json`).

## 2. Models

| Key | Format | Dataset | Features | Candidates | Status |
|---|---|---|---|---|---|
| `text` | TXT / EML / pasted text | SMS Spam Collection (UCI, CC BY 4.0) | TF-IDF word 1–2-grams + char_wb 2–5-grams on normalised text (URLs, e-mails, money, phone numbers and numbers replaced by tokens) | Logistic Regression, Complement NB, calibrated Linear SVM | **Trained** |
| `exe` | EXE (PE) | EMBER 2018 v2 (pre-extracted features, no binaries) | 50 documented features: header flags, section entropy, W+X sections, entry point location, import counts by behaviour group, string statistics | LR, Random Forest, Gradient Boosting, XGBoost | **Trained** |
| `pdf` | PDF | CIC-Evasive-PDFMal2022 (features table, CSV/Parquet) | 21 PDFiD keyword counts + Colors + pages, encryption, embedded-file count, header version | LR, RF, GB, XGBoost | **Trained** |
| `apk` | APK | Drebin-215 (CSV) | 215 binary indicators: 115 permissions, 23 intent actions, 77 API calls / classes / command strings, mapped by name | LR, RF, GB, XGBoost | **Trained** |

Training commands:

```bat
.venv\Scripts\python machine_learning\text\train_text.py
.venv\Scripts\python machine_learning\exe\train_exe.py --max-rows 300000
.venv\Scripts\python machine_learning\pdf\train_pdf.py --feature-set robust
.venv\Scripts\python machine_learning\apk\train_apk.py
```

After training, press **Reload models** (or `POST /api/models/reload`) or restart the backend.

## 3. Text model results (held-out test split)

5,574 messages → 5,171 after de-duplication (653 spam). Test split: 776 messages.

| Algorithm | Validation F1 | Validation FPR | Test F1 | Test FPR |
|---|---|---|---|---|
| **Logistic Regression (selected)** | 0.969 | 0.003 | 0.963 | 0.000 |
| Complement Naive Bayes | 0.954 | 0.007 | 0.939 | 0.010 |
| Linear SVM (calibrated) | 0.969 | 0.003 | 0.963 | 0.000 |

Logistic Regression and the calibrated SVM tied on validation F1 and FPR; Logistic Regression was
kept (first candidate on a tie). It is also simpler and gives exact per-word explanations.

Selected model on the test split: accuracy 0.991, precision 1.000, recall 0.929, ROC AUC 0.998
(TN 678, FP 0, FN 7, TP 91). Full figures, including validation scores for every candidate, are
on the **Models** page.

**Language support.** The SMS corpus is English only, so the model is applied **only to English**.
Malayalam, Hindi and Manglish messages are detected (Unicode script ranges, Manglish lexicon)
and analysed with the rule-based scam lexicon and URL heuristics; the app explicitly states that
no ML prediction was made. To add a language, place a CSV with `text,label,language` columns in
`datasets/text/multilingual/` and retrain: a language is marked supported only when its test
split has ≥ 30 messages covering both classes.

## 3b. PDF model results

Source table: 10,023 rows (5,555 malicious, 4,468 benign).

1. **Failed extractions removed (1,116 rows; 1,079 malicious, 37 benign).** The dataset marks features
   its authors could not extract with −1. These failures are almost entirely malicious files, so a model
   would learn "−1 ⇒ malicious", a shortcut that never occurs at scan time, because FileGuard's extractor
   always produces real counts. Keeping them would inflate test scores. A malformed `%PDF-` header is
   kept as a genuine signal (the live scanner also reports −1 for it).
2. **De-duplication: 4,692 exact duplicate feature vectors removed** (+4 conflicting-label rows). Many
   malicious samples are near-identical variants; leaving them would place copies in both train and test.
   Final data: 4,211 unique rows (3,155 benign, 1,056 malicious) → test split 632.

| Algorithm | Validation F1 | Test accuracy | Test precision | Test recall | Test F1 | Test FPR | ROC AUC |
|---|---|---|---|---|---|---|---|
| Logistic Regression | 0.876 | 0.929 | 0.952 | 0.753 | 0.841 | 0.013 | 0.973 |
| **Random Forest (selected)** | **0.962** | 0.979 | 0.993 | 0.924 | 0.957 | 0.002 | 0.996 |
| Gradient Boosting | 0.955 | 0.975 | 0.986 | 0.911 | 0.947 | 0.004 | 0.994 |
| XGBoost (CUDA) | 0.959 | 0.981 | 0.993 | 0.930 | 0.961 | 0.002 | 0.993 |

Selected model confusion matrix (test): TN 473, FP 1, FN 12, TP 146. XGBoost scored marginally higher on
test, but selection uses validation only; choosing by test score would be test-set leakage.

Behaviour on the demo fixtures: clean PDF 4% malicious probability; JavaScript/OpenAction 100%;
obfuscated names 99%; `/Launch` + attachment only 48% (Launch-based samples are rare in the data). The
critical structural rule still classifies it High Risk, which illustrates why the hybrid design is used.

## 3c. APK model results (Drebin-215)

15,036 apps (5,560 malware, 9,476 benign), 215 binary features. **7,776 exact duplicate feature vectors
were removed** (+6 conflicting-label rows): many apps of the same malware family have identical
indicator vectors. Final data: 7,254 unique apps (5,537 benign, 1,717 malware) → test split 1,089.

| Algorithm | Validation F1 | Test accuracy | Test precision | Test recall | Test F1 | Test FPR | ROC AUC |
|---|---|---|---|---|---|---|---|
| Logistic Regression | 0.938 | 0.964 | 0.936 | 0.911 | 0.923 | 0.019 | 0.992 |
| Random Forest | 0.940 | 0.968 | 0.967 | 0.895 | 0.930 | 0.010 | 0.991 |
| Gradient Boosting | 0.939 | 0.959 | 0.938 | 0.884 | 0.910 | 0.018 | 0.990 |
| **XGBoost (selected, CUDA)** | **0.963** | 0.979 | 0.950 | 0.961 | 0.956 | 0.016 | 0.997 |

Selected model confusion matrix (test): TN 818, FP 13, FN 10, TP 248.

**Feature mapping.** `apk_features.feature_value()` maps every column style to live Androguard output:
permissions (manifest), intent actions (manifest filters, including the abbreviated `intent.action.RUN`),
`Class.method` and `pkg.Class` references (DEX method/type references, with `.init` → `<init>`, and
`L`-prefixed names normalised), types used only as fields/parameters (DEX string-pool descriptors), and
bare identifiers / command strings such as `chmod`, `/system/bin` (DEX string pool). A regression test
covers each style.

**Limitation (observed).** The project's demo APKs are tiny synthetic files with only a handful of API
references, far from real apps (which reference hundreds of framework classes). The model rates the
SMS-sending "calculator" 99.9% malicious (driven by `SEND_SMS`, `SmsManager`), but it also rates the
minimal "navigation" fixture 59%. The model was not tuned to the fixtures; out-of-distribution inputs are
a known weakness, and the explanation always shows which indicators (present or absent) drove the
probability.

## 4. EXE model (EMBER 2018)

EMBER contains features extracted with LIEF from 1.1 M PE files; it contains no executables.
Only labelled rows are used (label −1 = unlabelled, skipped). The training script reservoir-samples
`--max-rows` labelled rows (default 300,000) from EMBER's **training files only**
(`train_features_*.jsonl`). The standard 70/15/15 protocol (§1) is applied to them.

EMBER's official `test_features.jsonl` contains samples first seen *after* the training period. It is
never used for training or selection. The final model is additionally evaluated on all of its labelled
rows and reported as a **temporal hold-out**. This is a stricter, more realistic test than a random split
because malware evolves over time.

`features_from_ember()` maps EMBER's JSON to the same 50 features that `features_from_pe()`
computes with pefile at scan time (same string regexes, entropy over raw section bytes, same
entry-section test). Residual differences between LIEF and pefile parsing on unusual files are a
known source of training/serving skew; `machine_learning/exe/check_local_benign.py` measures it on
local Windows system executables (presumed benign, never part of EMBER). Results: see the Models page
and `trained_models/evaluation/exe_local_benign.json`.

### Results

Download verified against the published SHA-256. Training files: 600,000 labelled rows (300k benign,
300k malicious; unlabelled rows skipped); reservoir sample of 300,000 (seed 42) → 12,882 exact duplicate
feature vectors removed → 287,118 rows (148,519 benign / 138,599 malicious) → split 200,982 / 43,068 / 43,068.

| Algorithm | Validation F1 | Test accuracy | Test precision | Test recall | Test F1 | Test FPR | ROC AUC | Train time |
|---|---|---|---|---|---|---|---|---|
| Logistic Regression | 0.798 | 0.799 | 0.770 | 0.830 | 0.799 | 0.231 | 0.880 | 0.9 s |
| **Random Forest (selected)** | **0.966** | 0.968 | 0.972 | 0.961 | 0.967 | 0.026 | 0.996 | 13 s |
| Gradient Boosting | 0.877 | 0.877 | 0.853 | 0.901 | 0.876 | 0.145 | 0.950 | 56 s |
| XGBoost (CUDA) | 0.952 | 0.954 | 0.953 | 0.952 | 0.952 | 0.044 | 0.991 | 1.4 s |

Selected model, random test split: TN 21,699, FP 579, FN 807, TP 19,983.

**Temporal hold-out** (EMBER official test set, 200,000 labelled, newer samples, never used before):
accuracy 0.952, precision 0.954, recall 0.950, **F1 0.952, FPR 0.046**, ROC AUC 0.989
(TN 95,366, FP 4,634, FN 4,974, TP 95,026). The drop from 0.967 to 0.952 F1, with the false-positive rate
rising from 2.6% to 4.6%, quantifies the effect of time: the realistic expectation for unseen software
is the temporal figure, not the random-split figure.

**Local benign check** (`check_local_benign.py`): 400 executables from `C:\Windows\System32`, features
computed by pefile at scan time: **0 flagged** (highest probability 0.27). This indicates no major
training/serving skew between EMBER's LIEF features and FileGuard's pefile features. It does not test
detection of malicious files; that evidence comes from the EMBER test sets, because no live malware is
placed on the development machine.

**Runtime:** model file 97 MB, loaded once (≈3 s); prediction ≈ 44 ms; SHAP TreeExplainer ≈ 3 s per file.

**Hybrid disagreement example:** `explorer.exe` has ML probability 0.12, but its keyboard-hook and
process-manipulation imports trigger heuristic and YARA indicators, so the hybrid score is Suspicious
(46.2). The score formula lets one strong source dominate (0.6 × max). This is a known false positive of the
heuristic layer; ML-aware weighting of heuristics is future work.

Known limitation: EMBER 2018 samples date from 2018, so newer malware families and newer compilers
are under-represented (temporal drift).

## 5. Explainability (XAI)

`backend/app/ml/explain.py`

* Tree models (RF, GB, XGBoost): SHAP `TreeExplainer`.
* Linear tabular models: SHAP `LinearExplainer` with a background sample stored at training time.
* Text model: exact per-term contributions, coefficient × TF-IDF value (for a linear model this
  equals the SHAP value under the independence assumption), mapped back to readable words.

The Results page shows the top features pushing the prediction towards *malicious* or *benign*, and
the Models page shows global feature importance.

## 6. Hybrid risk score

The final score combines ML, YARA and structural evidence. It is a **transparent heuristic, not a
calibrated probability** (`backend/app/detection/risk_scoring.py`):

```
component      = noisy-OR of indicator severities  (info 0, low .10, medium .25, high .45, critical .80)
weights        = ml 0.5 · signature 0.25 · structural 0.25  (renormalised over available components)
score          = 0.6 × max(components) + 0.4 × weighted mean
critical floor = any critical indicator → score ≥ 75
classes        = Low ≤ 30 · Suspicious 31–70 · High ≥ 71 · Inconclusive if analysis incomplete
```

With ML evidence alone (no YARA or structural hits) the formula gives score = 0.8 × 100 × probability,
because the empty signature and structural components still take part in the weighted mean.

### Threshold validation

`machine_learning/evaluation/validate_thresholds.py` scores held-out data with the real `compute_risk()`.
PDF, APK and EXE use ML evidence only, because their datasets contain no files. Text uses the full hybrid pipeline:

| Model · data | Samples | Flagged (> 30): recall | Flagged: FPR | High (> 70): precision | High: FPR | Best-F1 cut-off |
|---|---|---|---|---|---|---|
| PDF · test split | 632 | 0.956 | 0.013 | 1.000 | 0.000 | > 25 |
| APK · test split | 1,089 | 0.969 | 0.018 | 0.987 | 0.004 | > 50 |
| EXE · EMBER temporal test set | 200,000 | 0.969 | 0.090 | 0.998 | 0.001 | > 40 |
| Text · SMS test split (hybrid) | 776 | 0.949 | 0.004 | 1.000 | 0.000 | > 50 |

* **High Risk is reliable:** 98.7–100% of files scoring above 70 are malicious, with ≤ 0.4% of benign files reaching it.
* **Suspicious is the uncertainty band by design:** the warning threshold (30) catches 95–97% of malware.
  The cost is some benign warnings, largest for newer executables (9% of EMBER's temporal benign set).
  The F1-optimal cut-offs lie between 25 and 50, so 30 deliberately favours recall: a Suspicious result
  means "verify before opening", not "malware".
* The thresholds were fixed before this evaluation and were **not** changed in response to it, to keep
  every reported figure unbiased.

Privacy-context indicators (APK permissions vs app category) are excluded from the malware score
and reported as a separate privacy score.

## 7. Evaluation of detection methods

`machine_learning/evaluation/evaluate_text_methods.py` compares, on the same held-out test split:

| Method | Precision | Recall | F1 | FPR |
|---|---|---|---|---|
| Rules + signatures only (score > 30) | 0.500 | 0.010 | 0.020 | 0.0015 |
| ML only | 1.000 | 0.929 | 0.963 | 0.000 |
| Hybrid (FileGuard) | 0.969 | 0.949 | 0.959 | 0.0044 |

Interpretation: the rule set targets phishing-style scams (links, OTP/KYC requests, impersonation)
and on its own almost never reaches the Suspicious threshold on SMS marketing spam. The rules
were deliberately **not** tuned on this test set. Combining them with ML recovers two
additional spam messages (recall +2 points) at the cost of three false positives; F1 is
effectively unchanged. The rules mainly contribute explanations and coverage for languages the model
does not support.

`machine_learning/evaluation/evaluate_sanitization.py` measures PDF sanitization on the demo
fixtures: 3/3 PDFs with active content fully neutralised (mean risk 73.3 → 6.7), pages and
extracted text preserved (similarity 1.0). The fixtures are synthetic, so this verifies the engine's
behaviour, not performance on real-world malware.

## 8. Honest limitations

* Drebin-215 malware comes from the Drebin collection (2010–2012); modern malware and apps built for recent Android versions may look different.
* The PDF model has no independent benign/malicious test set beyond the dataset's own split, and it
  under-weights rare attack types (e.g. `/Launch`); structural rules compensate for these.
* The text model is English-only; the multilingual feature is rule-based for ML/HI/Manglish.
* Signature and structural indicators can produce false positives on legitimate software that uses
  powerful APIs (e.g. `explorer.exe` uses keyboard hooks and process APIs).
* A low risk score is never a guarantee of safety: static analysis cannot see runtime-only behaviour.
