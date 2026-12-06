from app.engine.schemas import ExplanationSchema, IndicatorSchema, ThreatIntelCheckSchema


def build_prevention_actions(detected_type: str, risk_category: str) -> list[str]:
    actions = [
        "Do not click any unverified links, download attachments, or scan unknown QR codes.",
        "Never share OTPs, UPI PINs, passwords, or CVV numbers with anyone.",
    ]
    if detected_type == "recruitment":
        actions.append("Verify the job offer directly on the company's official careers portal or via an official corporate email.")
        actions.append("Never pay registration, training, or laptop deposits for employment.")
    elif detected_type == "url":
        actions.append("Navigate to the official website manually by typing the known domain instead of using the submitted link.")
    elif detected_type == "email":
        actions.append("Inspect the full sender address and Reply-To header; contact the organization through a known official number.")
    elif detected_type == "fake_offer":
        actions.append("Independently verify promotional offers on the brand's official app or website before making any payment.")

    if risk_category in {"High Risk", "Critical Risk"}:
        actions.append("If you shared credentials or transferred money, contact your bank immediately and report at cybercrime.gov.in or call 1930 (India).")
    return actions


def build_deterministic_explanation(
    detected_type: str,
    risk_score: int,
    risk_category: str,
    indicators: list[IndicatorSchema],
    intel_checks: list[ThreatIntelCheckSchema],
    unverified_claims: list[str],
    recommended_actions: list[str],
) -> ExplanationSchema:
    what_analyzed = f"Submitted content was analyzed using the {detected_type.replace('_', ' ')} intelligence pipeline."

    if indicators:
        ind_names = ", ".join(i.name for i in indicators[:4])
        suspicious_summary = f"Detected {len(indicators)} risk indicator(s): {ind_names}."
        evidence_snippets = []
        for ind in indicators[:3]:
            for ev in ind.evidence[:1]:
                evidence_snippets.append(f"[{ind.indicator_id}] {ev.snippet}")
        evidence_summary = "; ".join(evidence_snippets) if evidence_snippets else "Pattern-based structural indicators matched."
    else:
        suspicious_summary = "No deterministic scam indicators were triggered in the submitted content."
        evidence_summary = "No malicious keywords, header mismatches, or structural anomalies were observed."

    if risk_category == "Inconclusive":
        why_matters = "Insufficient verifiable evidence was available to classify this content as safe or malicious."
    elif risk_score >= 60:
        why_matters = "Multiple high-severity indicators suggest active social engineering, credential harvesting, or financial fraud."
    elif risk_score >= 20:
        why_matters = "Some cautionary patterns were detected; independent verification is recommended before taking action."
    else:
        why_matters = "No strong scam indicators were found, though standard digital hygiene still applies."

    unavailable_providers = [c.provider for c in intel_checks if c.check_status in {"unavailable", "error"}]
    what_unverified = list(unverified_claims)
    if unavailable_providers:
        what_unverified.append(f"External threat-intelligence providers unavailable: {', '.join(unavailable_providers)}.")

    return ExplanationSchema(
        what_was_analyzed=what_analyzed,
        suspicious_indicators_summary=suspicious_summary,
        supporting_evidence_summary=evidence_summary,
        why_it_matters=why_matters,
        what_could_not_be_verified=what_unverified,
        recommended_next_steps=recommended_actions,
        ai_provider_used=None,
    )
