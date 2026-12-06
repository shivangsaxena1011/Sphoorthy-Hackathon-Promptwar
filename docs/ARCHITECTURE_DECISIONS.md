# Architecture Decisions (ADRs)

## ADR-001: SQLAlchemy ORM + Alembic (SQLite Dev / PostgreSQL Prod)
- **Decision**: Use SQLAlchemy 2.0 ORM with Alembic migrations, targeting SQLite for local development/testing and PostgreSQL for production.
- **Rationale**: Eliminates raw SQLite coupling from CodexMonarch while ensuring relational integrity, migrations, and production scalability.

## ADR-002: Evidence-Driven Deterministic + Optional AI Hybrid Engine
- **Decision**: All risk scores (`0-100`) are computed deterministically from weighted, evidence-backed indicators. Optional LLM analysis (Gemini) enriches contextual explanations but never fabricates threat intel or overrides deterministic evidence.
- **Rationale**: Guarantees 100% offline/credential-free operation, explainability, and zero hallucinated verdicts.

## ADR-003: SSRF-Safe URL Intelligence
- **Decision**: The primary backend never fetches arbitrary user-submitted URLs. URL analysis uses structural/lexical/homograph/punycode heuristics + optional reputation APIs (Google Safe Browsing, VirusTotal, URLhaus) with private-IP/localhost/metadata blocking.
- **Rationale**: Prevents SSRF, DNS rebinding, and malicious payload execution.

## ADR-004: Argon2id + HttpOnly Cookie Sessions
- **Decision**: Hash passwords with Argon2id (`argon2-cffi`), issue opaque server-side session tokens stored as SHA-256 hashes in the DB, delivered via `HttpOnly`, `SameSite=Lax` cookies.
- **Rationale**: Protects against XSS token theft, rainbow tables, and enables immediate session revocation.
