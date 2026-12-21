# Viva preparation — likely questions and answers

## Concept and scope

**Q: What problem does FileGuard AI solve?**
Users receive files and messages (PDFs, APKs, executables, documents, archives, e-mails, SMS) whose
safety they cannot judge. FileGuard performs static analysis locally, combines machine learning with
signatures and structural checks, explains *why* something is risky, and offers remediation (PDF
sanitization) and context (APK permissions vs app purpose).

**Q: Why static analysis only?**
Executing samples needs a hardened sandbox and puts the development machine at risk. Static analysis is
safe, fast (≈0.5 s per file here) and explainable. The trade-off: runtime-only behaviour (unpacked
payloads, downloaded stages) is invisible, which is why a low score is never presented as "safe".

**Q: What is innovative compared to a normal antivirus?**
1. **Explainability:** every result shows the indicators, the ML features or words that drove the
   prediction (SHAP / exact linear contributions), and a plain-language explanation of the score.
2. **Intelligent PDF sanitization**, with a measured before/after comparison and content preservation.
3. **Context-aware APK permission analysis:** the same permission is judged differently for a
   calculator and for a messaging app, and privacy risk is kept separate from malware risk.
4. **Multilingual scam detection** covering English, Malayalam, Hindi and Manglish, with honest
   per-language capability reporting.

## Machine learning

**Q: Which datasets and why?**
SMS Spam Collection (text, trained); CIC-Evasive-PDFMal2022 (PDF, trained on its feature table,
without the malicious PDF files); EMBER 2018 for PE files (features only, no live malware); Drebin-215
for APK (feature CSV). Public, citable, labelled datasets make results reproducible. No dataset was
fabricated.

**Q: How did you avoid data leakage?**
De-duplication before splitting (also removing texts that appear with both labels), stratified
70/15/15 split with a fixed seed, model selection on the validation split only, and a single
evaluation on the test split. Feature code is shared by training and inference.

**Q: Why choose Logistic Regression for text over SVM?**
On validation they tied exactly (F1 0.969, FPR 0.003), and on test both scored F1 0.963 with zero false
positives. Logistic Regression was kept on the tie. It is simpler, gives probabilities directly
and gives exact per-word explanations.

**Q: Your text model has 0 false positives — is it overfitting?**
The 0 is on a held-out set of 678 legitimate messages it never saw. Recall is 0.929 (7 spam messages
missed), so it is not trivially predicting everything. The dataset is a single English SMS corpus,
though, so performance on other message styles (WhatsApp, e-mail, other languages) is not claimed.

**Q: How does XAI work here?**
Tree models use SHAP TreeExplainer. Linear tabular models use LinearExplainer with a stored
background sample. For the TF-IDF linear text model, the contribution of each term is
coefficient × TF-IDF weight, which is exactly its additive contribution to the log-odds. The top
positive and negative contributions are shown.

**Q: Why not use a transformer (mBERT / XLM-R) for the multilingual part?**
There is no adequate public labelled scam dataset for Malayalam, Hindi or Manglish to fine-tune *and
evaluate* on. Without test data the accuracy for those languages cannot be claimed, so the
system uses transparent rules for them and states that no ML prediction was made. The pipeline accepts
a multilingual CSV, and a language becomes "supported" automatically once it has ≥ 30 test messages
covering both classes.

**Q: Your PDF dataset has 10,023 rows but you trained on 4,211. Why?**
1,116 rows had features the dataset authors failed to extract (−1), and 97% of those were malicious, a
shortcut the model would exploit that never occurs in live scans. Then 4,692 exact duplicate feature
vectors were removed so that copies cannot appear in both train and test. Smaller but honest data gives
trustworthy metrics (Random Forest: test F1 0.957, FPR 0.2%).

**Q: XGBoost had a higher test F1 than the model you chose. Why not use it?**
Model selection uses the validation split. Picking the winner by test score would make the test score
optimistically biased. The difference (0.961 vs 0.957) is within noise for 632 test samples.

**Q: Half of the Drebin rows were removed. Doesn't that waste data?**
7,776 of 15,036 apps had exactly the same 215-indicator vector as another app (malware families are
repackaged many times). Leaving them in would put identical rows in both train and test and inflate the
scores. The model learns the same patterns from one copy.

**Q: How do you know the EXE model works on new malware?**
EMBER's official test set contains samples first seen after the training period. It was never used for
training or selection. The model scores F1 0.952 there (FPR 4.6%) versus 0.967 (FPR 2.6%) on a random split.
The gap is the measured effect of malware evolving over time. A further check on 400 Windows
system executables flagged none, showing the live feature extractor matches the training features.

**Q: Why Random Forest over XGBoost for EXE?**
Higher validation F1 (0.966 vs 0.952) and lower FPR. XGBoost is faster to train, but selection is by
validation performance.

## Hybrid detection

**Q: How is the risk score computed?**
Each source (ML probability, YARA, structural indicators) becomes a 0–100 component. Indicator
severities are combined with noisy-OR: 1 − Π(1 − wᵢ). Score = 0.6 × max(component) + 0.4 ×
weighted mean (ML 0.5, signature 0.25, structural 0.25, renormalised over available components). A
critical indicator such as a PDF Launch action sets a floor of 75. Thresholds: ≤ 30 Low, 31–70
Suspicious, ≥ 71 High. Incomplete analysis gives Inconclusive.

**Q: Why are the thresholds 30 and 70? Did you validate them?**
They were fixed in advance and then validated on held-out data for all four models. Above 70, 98.7–100% of
files are truly malicious (≤ 0.4% false positives), so High Risk is reliable. Above 30, 95–97% of malware is
caught. The price is some benign warnings, largest on newer executables (9%). F1-optimal cut-offs range
from 25 to 50, so 30 is a deliberately recall-oriented warning level. They were not re-tuned on test data,
which would have biased the results.

**Q: Is the score a probability?**
No. It is a documented evidence aggregate. The ML probability is shown separately.

**Q: Did hybrid detection beat ML alone?**
On the SMS test set: hybrid recall 0.949 vs 0.929 for ML (2 more spam caught), but 3 false positives
vs 0, so F1 is essentially equal (0.959 vs 0.963). Rules alone reach only 0.010 recall, because they target
phishing patterns (links, OTP/KYC requests), not marketing spam. The value of the hybrid is coverage
where ML is unavailable (unsupported languages, untrained formats) and explainability, not a
higher F1 on this dataset. The rules were deliberately not tuned on the test set.

## Security engineering

**Q: How do you stop a malicious file attacking your own server?**
Parsers run in a separate spawned process with sockets disabled, a hard timeout (then killed) and low
priority. Uploads are streamed with a 50 MB cap and stored under random names outside the web root.
Archives have bomb, depth and traversal protections. DOCX XML is never fed to an XML parser. Type is
detected from content. Files are deleted after analysis.

**Q: What about the web app itself?**
Localhost binding, trusted-host allow-list (blocks DNS rebinding), strict CORS, CSP and frame-deny
headers, rate limiting, input-length limits, no rendering of document content, and links never fetched.

**Q: How does sanitization guarantee the PDF is safe?**
It does not, and the UI says so. It removes the known active-content mechanisms (JavaScript,
automatic actions, launch/import actions, embedded files, rich media, XFA, optionally links), drops
unreferenced objects, then **rescans** the copy and shows any remaining indicators. On the demo
fixtures all active elements were removed and text similarity stayed 100%.

**Q: Why might the APK privacy score be high for a legitimate app?**
Permissions are compared with what the selected category normally needs. An unusual permission is a
reason for caution, not proof of malware. That is why the privacy score is separate from the malware
score and the user can correct the category.

## Limitations and future work

* EXE results depend on EMBER (2018, temporal drift); Drebin-215 malware is from 2010–2012.
* Synthetic demo APKs are out-of-distribution for the APK model (a minimal benign fixture scores 59%).
* Text ML is English-only; other languages use rules.
* Heuristic false positives on legitimate software that uses powerful APIs (e.g. `explorer.exe`).
* Future: labelled Indian-language scam dataset + XLM-R fine-tuning, dynamic analysis in a VM sandbox,
  Office macro emulation, periodic model retraining.
