import re
from email import policy
from email.parser import Parser
from urllib.parse import urlparse
from app.engine.schemas import EvidenceSchema, IndicatorSchema


URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rb.gy", "cutt.ly"
}
FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "protonmail.com", "aol.com", "rediffmail.com"
}
SUSPICIOUS_TLDS = {".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".buzz", ".click"}
BRAND_KEYWORDS = ["paypal", "amazon", "microsoft", "apple", "google", "sbi", "hdfc", "icici", "axis", "fedex", "dhl", "ups"]


def _find_matches(pattern: str, text: str) -> list[str]:
    return [m.group(0) for m in re.finditer(pattern, text, flags=re.IGNORECASE)][:3]


def detect_content_type(text: str) -> str:
    stripped = text.strip()
    if re.match(r"^https?://\S+$", stripped, flags=re.IGNORECASE):
        return "url"
    if any(h in stripped for h in ("From:", "Subject:", "Reply-To:", "Return-Path:")) and "@" in stripped:
        return "email"
    recruitment_terms = ("offer letter", "job offer", "ctc", "stipend", "onboarding fee", "registration fee", "hr@", "interview", "package")
    if sum(1 for t in recruitment_terms if t in stripped.lower()) >= 2:
        return "recruitment"
    offer_terms = ("congratulations", "won", "lottery", "discount", "90% off", "investment", "guaranteed return", "claim your")
    if sum(1 for t in offer_terms if t in stripped.lower()) >= 2:
        return "fake_offer"
    return "phishing"


def detect_phishing_indicators(text: str) -> list[IndicatorSchema]:
    indicators: list[IndicatorSchema] = []

    otp_hits = _find_matches(r"\b(otp|one[- ]time password|pin|cvv|passcode|security code|login credentials|verify your password)\b", text)
    if otp_hits:
        indicators.append(IndicatorSchema(
            indicator_id="PHISH-001",
            name="Credential or OTP Harvesting Request",
            severity="critical",
            detection_method="deterministic",
            source="Phishing Rule Engine",
            reliability="high",
            explanation="Message explicitly requests sensitive authentication credentials, OTPs, or payment security codes.",
            score_contribution=35,
            evidence=[EvidenceSchema(evidence_type="keyword_match", snippet=h, location="body") for h in otp_hits],
        ))

    urgency_hits = _find_matches(r"\b(urgent|immediately|within 24 hours|account suspended|blocked|legal action|last warning|act now|verify immediately)\b", text)
    if urgency_hits:
        indicators.append(IndicatorSchema(
            indicator_id="PHISH-002",
            name="High-Pressure Urgency or Threat Language",
            severity="high",
            detection_method="deterministic",
            source="Phishing Rule Engine",
            reliability="high",
            explanation="Uses artificial urgency or threats of account suspension/legal action to bypass careful verification.",
            score_contribution=22,
            evidence=[EvidenceSchema(evidence_type="phrase_match", snippet=h, location="body") for h in urgency_hits],
        ))

    impersonation_hits = _find_matches(r"\b(kyc update|pan card|aadhaar|bank alert|customer support|irs|income tax|customs duty)\b", text)
    if impersonation_hits:
        indicators.append(IndicatorSchema(
            indicator_id="PHISH-003",
            name="Institutional or Government Impersonation Pattern",
            severity="high",
            detection_method="heuristic",
            source="Phishing Rule Engine",
            reliability="medium",
            explanation="References banking KYC, tax, or government verification workflows commonly abused in impersonation scams.",
            score_contribution=20,
            evidence=[EvidenceSchema(evidence_type="phrase_match", snippet=h, location="body") for h in impersonation_hits],
        ))

    return indicators


def detect_url_indicators(url: str) -> list[IndicatorSchema]:
    indicators: list[IndicatorSchema] = []
    parsed = urlparse(url.strip())
    hostname = (parsed.hostname or "").lower()

    if parsed.scheme == "http":
        indicators.append(IndicatorSchema(
            indicator_id="URL-001",
            name="Unencrypted HTTP Scheme",
            severity="medium",
            detection_method="deterministic",
            source="URL Structural Analyzer",
            reliability="high",
            explanation="URL uses unencrypted HTTP instead of HTTPS.",
            score_contribution=15,
            evidence=[EvidenceSchema(evidence_type="scheme", snippet=url[:120], location="scheme")],
        ))

    if hostname in URL_SHORTENERS:
        indicators.append(IndicatorSchema(
            indicator_id="URL-002",
            name="URL Shortener Obfuscation",
            severity="medium",
            detection_method="deterministic",
            source="URL Structural Analyzer",
            reliability="high",
            explanation="Uses a URL shortener that hides the true destination domain.",
            score_contribution=20,
            evidence=[EvidenceSchema(evidence_type="hostname", snippet=hostname, location="domain")],
        ))

    if "xn--" in hostname or any(ord(c) > 127 for c in hostname):
        indicators.append(IndicatorSchema(
            indicator_id="URL-003",
            name="Punycode / Unicode Homograph Indicator",
            severity="high",
            detection_method="deterministic",
            source="URL Structural Analyzer",
            reliability="high",
            explanation="Domain contains Punycode (xn--) or non-ASCII characters, which can be used for homograph spoofing.",
            score_contribution=30,
            evidence=[EvidenceSchema(evidence_type="hostname", snippet=hostname, location="domain")],
        ))

    if any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS):
        indicators.append(IndicatorSchema(
            indicator_id="URL-004",
            name="High-Abuse Top-Level Domain",
            severity="medium",
            detection_method="heuristic",
            source="URL Structural Analyzer",
            reliability="medium",
            explanation="Domain uses a TLD frequently associated with disposable phishing infrastructure.",
            score_contribution=18,
            evidence=[EvidenceSchema(evidence_type="tld", snippet=hostname, location="domain")],
        ))

    for brand in BRAND_KEYWORDS:
        if brand in hostname and not hostname.endswith(f"{brand}.com") and not hostname.endswith(f"{brand}.in"):
            indicators.append(IndicatorSchema(
                indicator_id="URL-005",
                name="Potential Brand Lookalike Domain",
                severity="high",
                detection_method="heuristic",
                source="URL Structural Analyzer",
                reliability="medium",
                explanation=f"Hostname contains '{brand}' but does not match the primary official domain.",
                score_contribution=28,
                evidence=[EvidenceSchema(evidence_type="lookalike_domain", snippet=hostname, location="domain")],
            ))
            break

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname):
        indicators.append(IndicatorSchema(
            indicator_id="URL-006",
            name="Raw IP Address Hostname",
            severity="high",
            detection_method="deterministic",
            source="URL Structural Analyzer",
            reliability="high",
            explanation="URL points directly to an IPv4 address rather than a registered domain name.",
            score_contribution=25,
            evidence=[EvidenceSchema(evidence_type="ip_host", snippet=hostname, location="domain")],
        ))

    return indicators


def detect_recruitment_indicators(text: str) -> list[IndicatorSchema]:
    indicators: list[IndicatorSchema] = []

    fee_hits = _find_matches(r"\b(registration fee|security deposit|training fee|processing fee|laptop deposit|pay\s*(?:rs\.?|inr|\$|usd)?\s*\d+)\b", text)
    if fee_hits:
        indicators.append(IndicatorSchema(
            indicator_id="REC-001",
            name="Upfront Payment or Registration Fee Demand",
            severity="critical",
            detection_method="deterministic",
            source="CodexMonarch Recruitment Engine",
            reliability="high",
            explanation="Legitimate employers do not require candidates to pay registration, training, or security deposits.",
            score_contribution=45,
            evidence=[EvidenceSchema(evidence_type="fee_demand", snippet=h, location="document") for h in fee_hits],
        ))

    free_email_hits = _find_matches(r"\b[A-Za-z0-9._%+-]+@(gmail|yahoo|hotmail|outlook|rediffmail)\.com\b", text)
    if free_email_hits:
        indicators.append(IndicatorSchema(
            indicator_id="REC-002",
            name="Recruiter Using Free Webmail Domain",
            severity="high",
            detection_method="deterministic",
            source="CodexMonarch Recruitment Engine",
            reliability="high",
            explanation="Official corporate recruitment communications normally originate from a verified company domain, not free webmail.",
            score_contribution=25,
            evidence=[EvidenceSchema(evidence_type="email_domain", snippet=h, location="contact") for h in free_email_hits],
        ))

    unrealistic_hits = _find_matches(r"\b(no interview|direct joining|guaranteed job|earn\s*(?:rs\.?|inr|\$)\s*\d{4,}\s*(?:daily|per day|weekly)|100% placement)\b", text)
    if unrealistic_hits:
        indicators.append(IndicatorSchema(
            indicator_id="REC-003",
            name="Unrealistic Hiring or Compensation Promise",
            severity="high",
            detection_method="heuristic",
            source="CodexMonarch Recruitment Engine",
            reliability="medium",
            explanation="Promises direct joining without interviews or unusually high daily/weekly payouts.",
            score_contribution=22,
            evidence=[EvidenceSchema(evidence_type="unrealistic_claim", snippet=h, location="document") for h in unrealistic_hits],
        ))

    return indicators


def detect_email_indicators(raw_email: str) -> list[IndicatorSchema]:
    indicators: list[IndicatorSchema] = []
    msg = Parser(policy=policy.default).parsestr(raw_email)
    from_hdr = str(msg.get("From", "") or "")
    reply_to = str(msg.get("Reply-To", "") or "")

    from_match = re.search(r"@([A-Za-z0-9.-]+)", from_hdr)
    reply_match = re.search(r"@([A-Za-z0-9.-]+)", reply_to)
    if from_match and reply_match and from_match.group(1).lower() != reply_match.group(1).lower():
        indicators.append(IndicatorSchema(
            indicator_id="EMAIL-001",
            name="From vs. Reply-To Domain Mismatch",
            severity="high",
            detection_method="deterministic",
            source="Email Header Analyzer",
            reliability="high",
            explanation=f"Sender domain ({from_match.group(1)}) differs from Reply-To domain ({reply_match.group(1)}), a common spoofing tactic.",
            score_contribution=30,
            evidence=[EvidenceSchema(evidence_type="header_mismatch", snippet=f"From: {from_hdr} | Reply-To: {reply_to}", location="headers")],
        ))

    attach_hits = _find_matches(r"\b\S+\.(exe|scr|bat|cmd|js|vbs|ps1|zip|iso|html)\b", raw_email)
    if attach_hits:
        indicators.append(IndicatorSchema(
            indicator_id="EMAIL-002",
            name="High-Risk Attachment Extension Mentioned",
            severity="high",
            detection_method="deterministic",
            source="Email Header Analyzer",
            reliability="high",
            explanation="References executable or scriptable attachment types often used for malware delivery.",
            score_contribution=28,
            evidence=[EvidenceSchema(evidence_type="attachment_name", snippet=h, location="attachment") for h in attach_hits],
        ))

    # Also run phishing body checks
    indicators.extend(detect_phishing_indicators(raw_email))
    return indicators


def detect_fake_offer_indicators(text: str) -> list[IndicatorSchema]:
    indicators: list[IndicatorSchema] = []

    prize_hits = _find_matches(r"\b(congratulations|you have won|lottery|lucky draw|claim your prize|gift card|90% off|95% off)\b", text)
    if prize_hits:
        indicators.append(IndicatorSchema(
            indicator_id="OFFER-001",
            name="Too-Good-To-Be-True Prize or Discount Claim",
            severity="high",
            detection_method="heuristic",
            source="Financial Offer Analyzer",
            reliability="medium",
            explanation="Uses unsolicited prize, lottery, or extreme discount claims to entice victims.",
            score_contribution=28,
            evidence=[EvidenceSchema(evidence_type="offer_claim", snippet=h, location="body") for h in prize_hits],
        ))

    qr_hits = _find_matches(r"\b(scan qr|qr code to receive|upi pin|enter pin to receive|send\s*(?:rs\.?|inr|\$)\s*\d+\s*to unlock)\b", text)
    if qr_hits:
        indicators.append(IndicatorSchema(
            indicator_id="OFFER-002",
            name="Suspicious QR / Reverse-Payment Request",
            severity="critical",
            detection_method="deterministic",
            source="Financial Offer Analyzer",
            reliability="high",
            explanation="Asks the user to scan a QR code or enter a UPI PIN to 'receive' money, which actually debits funds.",
            score_contribution=40,
            evidence=[EvidenceSchema(evidence_type="payment_trap", snippet=h, location="body") for h in qr_hits],
        ))

    invest_hits = _find_matches(r"\b(guaranteed return|double your money|risk[- ]free profit|crypto giveaway|daily profit)\b", text)
    if invest_hits:
        indicators.append(IndicatorSchema(
            indicator_id="OFFER-003",
            name="Unrealistic Investment Return Promise",
            severity="high",
            detection_method="deterministic",
            source="Financial Offer Analyzer",
            reliability="high",
            explanation="Promises guaranteed or risk-free financial returns, a hallmark of investment fraud.",
            score_contribution=32,
            evidence=[EvidenceSchema(evidence_type="investment_claim", snippet=h, location="body") for h in invest_hits],
        ))

    return indicators
