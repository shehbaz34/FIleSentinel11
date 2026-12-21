# APK dataset (Drebin-style)

**Status:** not downloaded. Needs your decision; see options below.

Option A: **Drebin-215** (recommended, CC BY 4.0): S. Y. Yerima, figshare
"Android malware dataset for machine learning" (`drebin-215-dataset-5560malware-9476-benign.csv`).
The figshare page blocked automated access, so please download it in a browser and save the CSV here.

Option B: the original **Drebin** dataset (TU Braunschweig) requires a request form to the authors.

Then run:
```bat
.venv\Scripts\python machine_learning\apk\train_apk.py
```
Only the feature CSV is needed. Never download APK malware samples.
