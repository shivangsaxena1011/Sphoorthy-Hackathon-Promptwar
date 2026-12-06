# Merge Strategy: ScamShield AI

1. **Unified Backend (FastAPI + SQLAlchemy + Alembic)**:
   - Adopt CodexMonarch's Python/FastAPI backend architecture, replacing raw SQLite calls with SQLAlchemy ORM models and Alembic migrations.
   - Centralize all detection into `app/engine/` (Phishing, URL, Recruitment, Email, Fake Offer) with a single versioned `ScanResult` schema.
2. **Unified Frontend (Next.js 16 + TypeScript + Tailwind v4)**:
   - Adopt ShieldCore AI's Next.js 16 + Tailwind v4 + Zustand + Recharts stack.
   - Connect all views to real FastAPI endpoints via a typed API client (`src/services/api.ts`), eliminating any mock/static data.
3. **Security & Resilience**:
   - Enforce Argon2id + HttpOnly/SameSite cookie sessions, SSRF-safe URL analysis, strict upload validation, prompt-injection isolation, and graceful `unavailable` states for optional external APIs.
