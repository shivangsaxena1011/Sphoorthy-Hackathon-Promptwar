from datetime import datetime
from typing import Literal, Optional
from pydantic import BaseModel, Field


class EvidenceSchema(BaseModel):
    evidence_type: str
    snippet: str
    location: Optional[str] = None


class IndicatorSchema(BaseModel):
    indicator_id: str
    name: str
    severity: Literal["low", "medium", "high", "critical"]
    detection_method: Literal["deterministic", "heuristic", "threat_intel", "ai_contextual"]
    source: str
    reliability: Literal["high", "medium", "low"]
    explanation: str
    score_contribution: int = Field(ge=0, le=100)
    evidence: list[EvidenceSchema] = Field(default_factory=list)


class ThreatIntelCheckSchema(BaseModel):
    provider: str
    checked_at: datetime
    check_status: Literal["completed", "unavailable", "error", "inconclusive"]
    match_status: Literal["threat_detected", "no_threat_detected", "inconclusive", "unknown"]
    relevant_evidence: Optional[str] = None
    provider_reference: Optional[str] = None
    failure_reason: Optional[str] = None


class ExplanationSchema(BaseModel):
    what_was_analyzed: str
    suspicious_indicators_summary: str
    supporting_evidence_summary: str
    why_it_matters: str
    what_could_not_be_verified: list[str] = Field(default_factory=list)
    recommended_next_steps: list[str] = Field(default_factory=list)
    ai_provider_used: Optional[str] = None


class ScanResultSchema(BaseModel):
    schema_version: str = "1.0.0"
    scan_id: str
    scan_type: str
    detected_type: str
    timestamp: datetime
    risk_score: int = Field(ge=0, le=100)
    risk_category: Literal[
        "Low Risk",
        "Caution",
        "Moderate Risk",
        "High Risk",
        "Critical Risk",
        "Inconclusive",
    ]
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_reliability: Literal["high", "medium", "low"]
    verification_status: Literal["verified", "partially_verified", "unverified", "inconclusive"]
    executive_summary: str
    detected_indicators: list[IndicatorSchema] = Field(default_factory=list)
    unverified_claims: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    intelligence_sources: list[ThreatIntelCheckSchema] = Field(default_factory=list)
    explanation: ExplanationSchema
