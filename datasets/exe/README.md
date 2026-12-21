# EXE dataset: EMBER 2018

**Status:** downloaded 2026-12-21 (archive SHA-256 verified: b6052eb8…7812, then deleted after extraction). Extracted feature files are in `ember2018/` (≈9.4 GB). Re-download from the source below if needed.

- Source: https://github.com/elastic/ember (archive `ember_dataset_2018_2.tar.bz2`, SHA-256 published in the repository)
- Contains pre-extracted **features** (JSON lines), not executables.
- Extract the `*.jsonl` files into `datasets/exe/ember2018/`, then:

```bat
.venv\Scripts\python machine_learning\exe\train_exe.py --max-rows 300000
```

Citation: H. S. Anderson, P. Roth, "EMBER: An Open Dataset for Training Static PE Malware Machine Learning Models", arXiv:1804.04637, 2018.
