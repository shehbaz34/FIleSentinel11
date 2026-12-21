# PDF dataset — CIC-Evasive-PDFMal2022

**Status:** must be downloaded manually (the CIC download page requires a registration form).

1. Open https://www.unb.ca/cic/datasets/pdfmal-2022.html and click **Download the dataset**.
2. Fill in the CIC form. You receive access to the dataset folder.
3. Download the **CSV feature file** (not the raw PDF samples; raw malware samples are not needed and should not be downloaded).
4. Copy the CSV into this folder (`datasets/pdf/`).
5. Train:

```bat
.venv\Scripts\python machine_learning\pdf\train_pdf.py
```

**Size:** 10,025 records (5,557 malicious, 4,468 benign), 37 static features according to the dataset page.

**Licence / terms (from the dataset page):** redistribution and mirroring are allowed, but any use must cite:

> M. Issakhani, P. Victor, A. Tekeoglu, A. H. Lashkari, "PDF Malware Detection Based on Stacking Learning", ICISSP 2022.

**Feature compatibility:** `backend/app/ml/features/pdf_features.py` re-implements the PDFiD keyword counting used for the dataset's structural features, so live uploads produce comparable values. See `docs/MACHINE_LEARNING.md`.
