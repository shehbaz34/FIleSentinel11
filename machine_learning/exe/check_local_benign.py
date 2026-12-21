"""
Out-of-distribution sanity check for the EXE model.

Scores Microsoft-shipped executables from C:\\Windows\\System32 with the *live*
feature extractor (pefile) and the trained EMBER model. These files are presumed
benign, were never part of EMBER, and are read only (never executed).

This is NOT a substitute for the held-out test metrics: System32 binaries are a
narrow, unrepresentative benign sample (all Microsoft, mostly signed, newer than
EMBER 2018). It checks whether features computed by pefile at scan time behave
like the EMBER (LIEF) features the model was trained on — a training/serving skew
check. Results are written to trained_models/evaluation/exe_local_benign.json.

    .venv\\Scripts\\python machine_learning\\exe\\check_local_benign.py [--limit 400]
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.ml import registry  # noqa: E402
from app.ml.features.exe_features import features_from_pe  # noqa: E402


def main() -> None:
    import pefile

    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=r"C:\Windows\System32")
    ap.add_argument("--limit", type=int, default=400)
    args = ap.parse_args()
    model = registry.load("exe")
    if model is None:
        raise SystemExit("No trained EXE model in trained_models/exe/")

    files = sorted(p for p in Path(args.dir).glob("*.exe") if p.is_file())[: args.limit]
    rows, failed = [], 0
    for p in files:
        try:
            data = p.read_bytes()
            pe = pefile.PE(data=data, fast_load=False)
            x, _ = model.vectorize(features_from_pe(pe, data))
            prob = model.predict_proba(x)
            rows.append({"file": p.name, "probability": round(prob, 4)})
        except Exception:  # noqa: BLE001
            failed += 1
    flagged = [r for r in rows if r["probability"] >= model.threshold]
    rows.sort(key=lambda r: -r["probability"])
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model_version": model.version,
        "directory": args.dir,
        "files_scored": len(rows),
        "files_failed_to_parse": failed,
        "threshold": model.threshold,
        "flagged_as_malicious": len(flagged),
        "local_false_positive_rate": round(len(flagged) / len(rows), 4) if rows else None,
        "highest_scoring": rows[:15],
        "note": ("Presumed-benign Microsoft system executables, not part of EMBER. Narrow sample; "
                 "measures training/serving feature skew and temporal drift, not general accuracy."),
    }
    out = ROOT / "trained_models" / "evaluation" / "exe_local_benign.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "highest_scoring"}, indent=2))
    print("Top scores:", rows[:10])


if __name__ == "__main__":
    main()
