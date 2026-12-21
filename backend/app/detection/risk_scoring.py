"""
Hybrid threat risk score (0–100).

IMPORTANT: the risk score is a transparent *heuristic aggregate* of several
evidence sources. It is NOT a calibrated probability that a file is malware.
The ML component's probability is shown separately.

Components (each 0–100, only included when available):
  ml          = model probability of the malicious class × 100
  signature   = noisy-OR of matched YARA rule severities × 100
  structural  = noisy-OR of structural / URL / context indicator severities × 100

  noisy-OR(w1..wn) = 1 − Π(1 − wi)   (each extra indicator adds diminishing risk)

  weighted   = Σ weight_c × component_c / Σ weight_c   over available components
  score      = 0.6 × max(components) + 0.4 × weighted

The max term lets one strong source (e.g. a confident ML model or a critical
signature) raise the score even if other sources see nothing; the weighted
term rewards agreement between sources.

Floors: a 'critical' indicator (e.g. PDF /Launch, EICAR) sets score ≥ 75.

Classification (fixed in advance; validated on held-out data by
machine_learning/evaluation/validate_thresholds.py, see docs/MACHINE_LEARNING.md):
  0–30 Low Risk · 31–70 Suspicious · 71–100 High Risk
  Inconclusive when analysis was incomplete (timeout, parse failure, encryption, ...).
"""
from __future__ import annotations

from dataclasses import dataclass

SEVERITY_WEIGHT = {"info": 0.0, "low": 0.10, "medium": 0.25, "high": 0.45, "critical": 0.80}
COMPONENT_WEIGHTS = {"ml": 0.5, "signature": 0.25, "structural": 0.25}
CRITICAL_FLOOR = 75.0
LOW_MAX = 30.0
SUSPICIOUS_MAX = 70.0


def noisy_or(weights: list[float]) -> float:
    p = 1.0
    for w in weights:
        p *= 1.0 - max(0.0, min(w, 1.0))
    return 1.0 - p


def classify(score: float) -> str:
    if score <= LOW_MAX:
        return "Low Risk"
    if score <= SUSPICIOUS_MAX:
        return "Suspicious"
    return "High Risk"


@dataclass
class RiskResult:
    score: float | None
    classification: str
    confidence: str
    components: dict
    explanation: list[str]

    def to_dict(self) -> dict:
        return {"score": self.score, "classification": self.classification, "confidence": self.confidence,
                "components": self.components, "explanation": self.explanation,
                "thresholds": {"low_max": LOW_MAX, "suspicious_max": SUSPICIOUS_MAX},
                "note": "The risk score is a heuristic aggregate of evidence, not a calibrated malware probability."}


def compute_risk(indicators: list[dict], yara_matches: list[dict], ml_probability: float | None,
                 analysis_complete: bool, yara_ran: bool = True) -> RiskResult:
    comps: dict[str, float] = {}
    explanation: list[str] = []

    if ml_probability is not None:
        comps["ml"] = round(ml_probability * 100, 1)
        explanation.append(f"Machine-learning model estimated {ml_probability:.0%} likelihood of the malicious class.")

    if yara_ran:
        sig = noisy_or([SEVERITY_WEIGHT.get(m.get("severity", "medium"), 0.25) for m in yara_matches]) * 100
        comps["signature"] = round(sig, 1)
        explanation.append(f"{len(yara_matches)} YARA signature(s) matched." if yara_matches
                           else "No YARA signatures matched.")

    # 'privacy' indicators (context-aware APK permissions) are reported separately and
    # deliberately do NOT influence the malware risk score.
    struct_inds = [i for i in indicators if i.get("source") not in ("yara", "privacy")]
    struct = noisy_or([SEVERITY_WEIGHT.get(i.get("severity", "info"), 0.0) for i in struct_inds]) * 100
    comps["structural"] = round(struct, 1)
    notable = [i for i in struct_inds if i.get("severity") not in ("info",)]
    explanation.append(f"{len(notable)} structural/content indicator(s) of low severity or above." if notable
                       else "No structural indicators of concern were found.")

    if not analysis_complete:
        explanation.append("Analysis was incomplete, so the result is Inconclusive. Treat the file with caution.")
        partial = _combine(comps)
        return RiskResult(round(partial, 1) if comps else None, "Inconclusive", "low", _comp_table(comps),
                          explanation)

    score = _combine(comps)
    has_critical = any(i.get("severity") == "critical" for i in struct_inds) or \
        any(m.get("severity") == "critical" for m in yara_matches)
    if has_critical and score < CRITICAL_FLOOR:
        score = CRITICAL_FLOOR
        explanation.append(f"A critical indicator was found, so the score was raised to at least {CRITICAL_FLOOR:.0f}.")

    confidence = "high" if "ml" in comps else "medium"
    if "ml" not in comps:
        explanation.append("No trained ML model was available for this format; the score relies on "
                           "signatures and structural analysis only.")
    return RiskResult(round(score, 1), classify(score), confidence, _comp_table(comps), explanation)


def _combine(comps: dict[str, float]) -> float:
    if not comps:
        return 0.0
    wsum = sum(COMPONENT_WEIGHTS[c] for c in comps)
    weighted = sum(COMPONENT_WEIGHTS[c] * v for c, v in comps.items()) / wsum
    return min(100.0, 0.6 * max(comps.values()) + 0.4 * weighted)


def _comp_table(comps: dict[str, float]) -> dict:
    wsum = sum(COMPONENT_WEIGHTS[c] for c in comps) or 1.0
    return {c: {"score": v, "weight": round(COMPONENT_WEIGHTS[c] / wsum, 3)} for c, v in comps.items()}
