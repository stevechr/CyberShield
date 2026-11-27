from app.risk import contextual_risk
def test_known_exploit_increases_risk():
    assert contextual_risk("high",exploit_known=True)>contextual_risk("high",exploit_known=False)
def test_risk_is_bounded():
    assert 0<=contextual_risk("critical",exploit_known=True,asset_criticality="critical")<=100
def test_low_confidence_reduces_score():
    assert contextual_risk("medium",evidence_confidence="low")<contextual_risk("medium",evidence_confidence="high")
