from datetime import datetime, timezone
import httpx
from app.core.config import get_settings
from app.engine.schemas import ThreatIntelCheckSchema

settings = get_settings()


async def check_url_threat_intel(url: str) -> list[ThreatIntelCheckSchema]:
    """
    Queries configured external threat-intelligence providers.
    Never fabricates results; explicitly reports 'unavailable' when credentials are missing.
    """
    now = datetime.now(timezone.utc)
    results: list[ThreatIntelCheckSchema] = []

    # 1. Google Safe Browsing
    if not settings.GOOGLE_SAFE_BROWSING_KEY:
        results.append(
            ThreatIntelCheckSchema(
                provider="Google Safe Browsing",
                checked_at=now,
                check_status="unavailable",
                match_status="unknown",
                failure_reason="GOOGLE_SAFE_BROWSING_KEY not configured",
            )
        )
    else:
        results.append(await _query_google_safe_browsing(url, settings.GOOGLE_SAFE_BROWSING_KEY))

    # 2. VirusTotal
    if not settings.VIRUSTOTAL_API_KEY:
        results.append(
            ThreatIntelCheckSchema(
                provider="VirusTotal",
                checked_at=now,
                check_status="unavailable",
                match_status="unknown",
                failure_reason="VIRUSTOTAL_API_KEY not configured",
            )
        )
    else:
        results.append(await _query_virustotal(url, settings.VIRUSTOTAL_API_KEY))

    # 3. URLhaus
    if not settings.URLHAUS_AUTH_KEY:
        results.append(
            ThreatIntelCheckSchema(
                provider="URLhaus",
                checked_at=now,
                check_status="unavailable",
                match_status="unknown",
                failure_reason="URLHAUS_AUTH_KEY not configured",
            )
        )
    else:
        results.append(await _query_urlhaus(url, settings.URLHAUS_AUTH_KEY))

    return results


async def _query_google_safe_browsing(url: str, api_key: str) -> ThreatIntelCheckSchema:
    now = datetime.now(timezone.utc)
    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "scamshield-ai", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            resp = await client.post(endpoint, json=payload)
            if resp.status_code != 200:
                return ThreatIntelCheckSchema(
                    provider="Google Safe Browsing",
                    checked_at=now,
                    check_status="error",
                    match_status="unknown",
                    failure_reason=f"HTTP {resp.status_code}",
                )
            data = resp.json()
            matches = data.get("matches", [])
            if matches:
                return ThreatIntelCheckSchema(
                    provider="Google Safe Browsing",
                    checked_at=now,
                    check_status="completed",
                    match_status="threat_detected",
                    relevant_evidence=f"Matched threatType: {matches[0].get('threatType')}",
                )
            return ThreatIntelCheckSchema(
                provider="Google Safe Browsing",
                checked_at=now,
                check_status="completed",
                match_status="no_threat_detected",
            )
    except Exception as exc:
        return ThreatIntelCheckSchema(
            provider="Google Safe Browsing",
            checked_at=now,
            check_status="error",
            match_status="unknown",
            failure_reason=str(exc)[:180],
        )


async def _query_virustotal(url: str, api_key: str) -> ThreatIntelCheckSchema:
    import base64

    now = datetime.now(timezone.utc)
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("utf-8").strip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            resp = await client.get(endpoint, headers={"x-apikey": api_key})
            if resp.status_code == 404:
                return ThreatIntelCheckSchema(
                    provider="VirusTotal",
                    checked_at=now,
                    check_status="completed",
                    match_status="inconclusive",
                    relevant_evidence="URL not found in VirusTotal dataset",
                )
            if resp.status_code != 200:
                return ThreatIntelCheckSchema(
                    provider="VirusTotal",
                    checked_at=now,
                    check_status="error",
                    match_status="unknown",
                    failure_reason=f"HTTP {resp.status_code}",
                )
            stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            if malicious > 0 or suspicious > 0:
                return ThreatIntelCheckSchema(
                    provider="VirusTotal",
                    checked_at=now,
                    check_status="completed",
                    match_status="threat_detected",
                    relevant_evidence=f"Detections: {malicious} malicious, {suspicious} suspicious",
                    provider_reference=f"https://www.virustotal.com/gui/url/{url_id}",
                )
            return ThreatIntelCheckSchema(
                provider="VirusTotal",
                checked_at=now,
                check_status="completed",
                match_status="no_threat_detected",
                provider_reference=f"https://www.virustotal.com/gui/url/{url_id}",
            )
    except Exception as exc:
        return ThreatIntelCheckSchema(
            provider="VirusTotal",
            checked_at=now,
            check_status="error",
            match_status="unknown",
            failure_reason=str(exc)[:180],
        )


async def _query_urlhaus(url: str, auth_key: str) -> ThreatIntelCheckSchema:
    now = datetime.now(timezone.utc)
    endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            resp = await client.post(endpoint, data={"url": url}, headers={"Auth-Key": auth_key})
            if resp.status_code != 200:
                return ThreatIntelCheckSchema(
                    provider="URLhaus",
                    checked_at=now,
                    check_status="error",
                    match_status="unknown",
                    failure_reason=f"HTTP {resp.status_code}",
                )
            data = resp.json()
            if data.get("query_status") == "ok":
                return ThreatIntelCheckSchema(
                    provider="URLhaus",
                    checked_at=now,
                    check_status="completed",
                    match_status="threat_detected",
                    relevant_evidence=f"URLhaus threat: {data.get('threat', 'malware_download')}",
                    provider_reference=data.get("urlhaus_reference"),
                )
            return ThreatIntelCheckSchema(
                provider="URLhaus",
                checked_at=now,
                check_status="completed",
                match_status="no_threat_detected",
            )
    except Exception as exc:
        return ThreatIntelCheckSchema(
            provider="URLhaus",
            checked_at=now,
            check_status="error",
            match_status="unknown",
            failure_reason=str(exc)[:180],
        )
