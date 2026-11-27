BASE = {"critical":95, "high":78, "medium":52, "low":25, "info":8}
def contextual_risk(severity, *, internet_exposed=True, asset_criticality="normal",
                    exploit_known=False, evidence_confidence="high", compensating_control=False):
    """Transparent prioritization heuristic; not a CVSS replacement."""
    score = BASE.get(severity.lower(), 8)
    score += 8 if internet_exposed else 0
    score += {"critical":12,"high":8,"normal":0,"low":-8}.get(asset_criticality,0)
    score += 12 if exploit_known else 0
    score *= {"high":1.0,"medium":0.8,"low":0.55}.get(evidence_confidence,0.55)
    if compensating_control: score -= 15
    return max(0, min(100, round(score)))
