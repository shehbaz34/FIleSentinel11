from app.detection.risk_scoring import classify, compute_risk, noisy_or


def ind(sev, source="structure"):
    return {"id": "x", "severity": sev, "source": source}


def test_noisy_or():
    assert noisy_or([]) == 0
    assert abs(noisy_or([0.5, 0.5]) - 0.75) < 1e-9


def test_thresholds():
    assert classify(0) == "Low Risk" and classify(30) == "Low Risk"
    assert classify(30.1) == "Suspicious" and classify(70) == "Suspicious"
    assert classify(70.1) == "High Risk"


def test_no_evidence_is_low_risk():
    r = compute_risk([], [], None, True)
    assert r.classification == "Low Risk" and r.score == 0


def test_info_indicators_do_not_raise_score():
    r = compute_risk([ind("info"), ind("info")], [], None, True)
    assert r.score == 0


def test_critical_floor():
    r = compute_risk([ind("critical")], [], None, True)
    assert r.score >= 75 and r.classification == "High Risk"


def test_confident_ml_alone_can_flag_high_risk():
    r = compute_risk([], [], 0.97, True)
    assert r.classification == "High Risk"


def test_low_ml_and_no_indicators_low():
    r = compute_risk([], [], 0.02, True)
    assert r.classification == "Low Risk"


def test_incomplete_is_inconclusive():
    r = compute_risk([ind("high")], [], None, False)
    assert r.classification == "Inconclusive"


def test_more_evidence_more_risk():
    a = compute_risk([ind("medium")], [], None, True).score
    b = compute_risk([ind("medium"), ind("high")], [], None, True).score
    c = compute_risk([ind("medium"), ind("high")], [{"severity": "high"}], None, True).score
    assert a < b < c
