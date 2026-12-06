import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import relationship
from app.core.database import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    return str(uuid.uuid4())


class User(Base):
    __tablename__ = "users"

    id = Column(String(36), primary_key=True, default=new_uuid)
    email = Column(String(255), unique=True, index=True, nullable=False)
    full_name = Column(String(120), nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(32), default="user", nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    sessions = relationship("UserSession", back_populates="user", cascade="all, delete-orphan")
    scans = relationship("Scan", back_populates="user", cascade="all, delete-orphan")
    incidents = relationship("Incident", back_populates="user", cascade="all, delete-orphan")


class UserSession(Base):
    __tablename__ = "user_sessions"

    id = Column(String(36), primary_key=True, default=new_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash = Column(String(64), unique=True, index=True, nullable=False)
    csrf_token = Column(String(64), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    revoked = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    user = relationship("User", back_populates="sessions")


class Scan(Base):
    __tablename__ = "scans"

    id = Column(String(36), primary_key=True, default=new_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_type = Column(String(40), nullable=False, index=True)  # phishing | url | recruitment | email | fake_offer | auto
    detected_type = Column(String(40), nullable=False)
    status = Column(String(32), default="completed", nullable=False)
    retention_expires_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)

    user = relationship("User", back_populates="scans")
    scan_input = relationship("ScanInput", back_populates="scan", uselist=False, cascade="all, delete-orphan")
    result = relationship("ScanResult", back_populates="scan", uselist=False, cascade="all, delete-orphan")
    artifacts = relationship("UploadedArtifact", back_populates="scan", cascade="all, delete-orphan")


class ScanInput(Base):
    __tablename__ = "scan_inputs"

    id = Column(String(36), primary_key=True, default=new_uuid)
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), unique=True, nullable=False)
    content_preview = Column(String(500), nullable=False)  # Redacted/truncated preview
    content_hash = Column(String(64), nullable=False, index=True)
    char_length = Column(Integer, default=0, nullable=False)
    input_metadata = Column(JSON, default=dict, nullable=False)

    scan = relationship("Scan", back_populates="scan_input")


class ScanResult(Base):
    __tablename__ = "scan_results"

    id = Column(String(36), primary_key=True, default=new_uuid)
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), unique=True, nullable=False)
    schema_version = Column(String(16), default="1.0.0", nullable=False)
    risk_score = Column(Integer, nullable=False, index=True)
    risk_category = Column(String(32), nullable=False)  # Low Risk | Caution | Moderate Risk | High Risk | Critical Risk | Inconclusive
    confidence = Column(Float, nullable=False)
    evidence_reliability = Column(String(24), nullable=False)  # high | medium | low
    verification_status = Column(String(32), nullable=False)  # verified | partially_verified | unverified | inconclusive
    executive_summary = Column(Text, nullable=False)
    explanation_json = Column(JSON, default=dict, nullable=False)
    unverified_claims = Column(JSON, default=list, nullable=False)
    recommended_actions = Column(JSON, default=list, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    scan = relationship("Scan", back_populates="result")
    indicators = relationship("RiskIndicator", back_populates="result", cascade="all, delete-orphan")
    intel_checks = relationship("ThreatIntelligenceCheck", back_populates="result", cascade="all, delete-orphan")


class RiskIndicator(Base):
    __tablename__ = "risk_indicators"

    id = Column(String(36), primary_key=True, default=new_uuid)
    result_id = Column(String(36), ForeignKey("scan_results.id", ondelete="CASCADE"), nullable=False, index=True)
    indicator_code = Column(String(64), nullable=False)
    name = Column(String(160), nullable=False)
    severity = Column(String(24), nullable=False)  # low | medium | high | critical
    detection_method = Column(String(40), nullable=False)  # deterministic | heuristic | threat_intel | ai_contextual
    source = Column(String(64), nullable=False)
    reliability = Column(String(24), nullable=False)
    explanation = Column(Text, nullable=False)
    score_contribution = Column(Integer, nullable=False)

    result = relationship("ScanResult", back_populates="indicators")
    evidence_items = relationship("EvidenceItem", back_populates="indicator", cascade="all, delete-orphan")


class EvidenceItem(Base):
    __tablename__ = "evidence_items"

    id = Column(String(36), primary_key=True, default=new_uuid)
    indicator_id = Column(String(36), ForeignKey("risk_indicators.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_type = Column(String(40), nullable=False)
    snippet = Column(Text, nullable=False)
    location = Column(String(120), nullable=True)

    indicator = relationship("RiskIndicator", back_populates="evidence_items")


class ThreatIntelligenceCheck(Base):
    __tablename__ = "threat_intelligence_checks"

    id = Column(String(36), primary_key=True, default=new_uuid)
    result_id = Column(String(36), ForeignKey("scan_results.id", ondelete="CASCADE"), nullable=False, index=True)
    provider = Column(String(64), nullable=False)
    checked_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    check_status = Column(String(32), nullable=False)  # completed | unavailable | error | inconclusive
    match_status = Column(String(32), nullable=False)  # threat_detected | no_threat_detected | inconclusive | unknown
    relevant_evidence = Column(Text, nullable=True)
    provider_reference = Column(String(255), nullable=True)
    failure_reason = Column(String(255), nullable=True)

    result = relationship("ScanResult", back_populates="intel_checks")


class UploadedArtifact(Base):
    __tablename__ = "uploaded_artifacts"

    id = Column(String(36), primary_key=True, default=new_uuid)
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    original_filename = Column(String(255), nullable=False)
    mime_type = Column(String(120), nullable=False)
    size_bytes = Column(Integer, nullable=False)
    sha256_hash = Column(String(64), nullable=False, index=True)
    extraction_status = Column(String(32), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    scan = relationship("Scan", back_populates="artifacts")


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(String(36), primary_key=True, default=new_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    incident_type = Column(String(64), nullable=False)  # clicked_link | shared_otp | transferred_money | uploaded_id | installed_app
    status = Column(String(32), default="open", nullable=False)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    user = relationship("User", back_populates="incidents")
    actions = relationship("IncidentAction", back_populates="incident", cascade="all, delete-orphan")


class IncidentAction(Base):
    __tablename__ = "incident_actions"

    id = Column(String(36), primary_key=True, default=new_uuid)
    incident_id = Column(String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    step_title = Column(String(200), nullable=False)
    completed = Column(Boolean, default=False, nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    incident = relationship("Incident", back_populates="actions")


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id = Column(String(36), primary_key=True, default=new_uuid)
    user_id = Column(String(36), nullable=True, index=True)
    event_type = Column(String(64), nullable=False, index=True)
    ip_address = Column(String(64), nullable=True)
    details = Column(JSON, default=dict, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)
