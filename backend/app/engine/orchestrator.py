import re
from datetime import datetime, timezone
from app.engine.detectors import (
    detect_content_type,
    detect_email_indicators,
    detect_fake_offer_indicators,
    detect_phishing_indicators,
    detect_recruitment_indicators,
    detect_url_indicators,
)
from app.engine.explainer import build_deterministic_explanation, build_prevention_actions
from app.engine.schemas import IndicatorSchema, ScanResultSchema, ThreatIntelCheckSchema
from app.services.ssrf_guard import validate_url_safety
from app.services.threat_intel import check_url_threat_intel


def classify_risk_category(score: int, is_inconclusive: bool) -> str:
    if is_inconclusive:
        return "Inconclusive"
    if score >= 80:
        return "Critical Risk"
    if score >= 60:
        return "High Risk"
    if score >= 40:
        return "Moderate Risk"
    if score >= 20:
        return "Caution"
    return "Low Risk"


async def run_scam_analysis(
    scan_id: str,
    content: str,
    requested_type: str = "auto",
) -> ScanResultSchema:
    now = datetime.now(timezone.utc)
    detected_type = detect_content_type(content) if requested_type == "auto" else requested_type

    indicators: list[IndicatorSchema] = []
    intel_checks: list[ThreatIntelCheckSchema] = []
    unverified_claims: list[str] = []

    if detected_type == "url":
        is_safe, reason = validate_url_safety(content)
        indicators.extend(detect_url_indicators(content))
        if is_safe:
            intel_checks = await check_url_threat_intel(content)
            for chk in intel_checks:
                if chk.match_status == "threat_detected":
                    indicators.append(
                        IndicatorSchema(
                            indicator_id=f"INTEL-{chk.provider.upper().replace(' ', '_')}",
                            name=f"{chk.provider} Threat Match",
                            severity="critical",
                            detection_method="threat_intel",
                            source=chk.provider,
                            reliability="high",
                            explanation=chk.relevant_evidence or "Flagged by external threat intelligence.",
                            score_contribution=50,
                        )
                    )
        else:
            unverified_claims.append(f"External URL lookup skipped due to SSRF safety policy: {reason}")
    elif detected_type == "recruitment":
        indicators.extend(detect_recruitment_indicators(content))
        unverified_claims.append("Company registration and recruiter identity were not verified against external corporate registries.")
    elif detected_type == "email":
        indicators.extend(detect_email_indicators(content))
    elif detected_type == "fake_offer":
        indicators.extend(detect_fake_offer_indicators(content))
    else:
        indicators.extend(detect_phishing_indicators(content))

    # Extract any embedded URLs in non-URL text for structural checks
    if detected_type != "url":
        embedded_urls = re.findall(r"https?://[^\s<>\"']+", content)[:3]
        for u in embedded_urls:
            indicators.extend(detect_url_indicators(u))

    raw_score = sum(i.score_contribution for i in indicators)
    risk_score = min(100, raw_score)

    is_inconclusive = len(content.strip()) < 12 and len(indicators) == 0
    risk_category = classify_risk_category(risk_score, is_inconclusive)

    if is_inconclusive:
        confidence = 0.25
        evidence_reliability = "low"
        verification_status = "inconclusive"
    elif indicators:
        high_rel = sum(1 for i in indicators if i.reliability == "high")
        confidence = min(0.95, 0.55 + 0.1 * len(indicators))
        evidence_reliability = "high" if high_rel >= 1 else "medium"
        verification_status = "partially_verified" if intel_checks else "unverified"
    else:
        confidence = 0.65
        evidence_reliability = "medium"
        verification_status = "partially_verified" if any(c.check_status == "completed" for c in intel_checks) else "unverified"

    recommended_actions = build_prevention_actions(detected_type, risk_category)
    explanation = build_deterministic_explanation(
        detected_type=detected_type,
        risk_score=risk_score,
        risk_category=risk_category,
        indicators=indicators,
        intel_checks=intel_checks,
        unverified_claims=unverified_claims,
        recommended_actions=recommended_actions,
    )

    executive_summary = (
        f"Classified as {risk_category} (Score: {risk_score}/100) under {detected_type.replace('_', ' ')} analysis. "
        f"{len(indicators)} indicator(s) detected."
    )

    return ScanResultSchema(
        scan_id=scan_id,
        scan_type=requested_type,
        detected_type=detected_type,
        timestamp=now,
        risk_score=risk_score,
        risk_category=risk_category,
        confidence=round(confidence, 2),
        evidence_reliability=evidence_reliability,
        verification_status=verification_status,
        executive_summary=executive_summary,
        detected_indicators=indicators,
        unverified_claims=unverified_claims,
        recommended_actions=recommended_actions,
        intelligence_sources=intel_checks,
        explanation=explanation,
    )
