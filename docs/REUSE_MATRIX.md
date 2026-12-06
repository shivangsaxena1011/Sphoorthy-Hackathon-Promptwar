# Component Reuse Matrix

| Component | Source | Classification | Rationale |
| :--- | :--- | :--- | :--- |
| FastAPI App & Router Pattern | CodexMonarch | **REUSE** | Clean modular FastAPI structure; serves as the unified backend foundation. |
| Document & OCR Engine (`pdfplumber`, `pypdf`, `pytesseract`) | CodexMonarch | **REFACTOR** | Reuse extraction logic, harden with strict MIME/magic-byte validation and size limits. |
| Recruitment Fraud Heuristics | CodexMonarch | **REFACTOR** | Integrate into the unified Scam Intelligence Engine as the Recruitment Fraud pipeline. |
| Raw SQLite `database.py` | CodexMonarch | **REBUILD** | Replace with SQLAlchemy ORM + Alembic supporting SQLite (dev/test) and PostgreSQL (prod). |
| Auth & Session (`security.py`) | CodexMonarch | **REFACTOR** | Upgrade to Argon2id hashing, HttpOnly/SameSite cookies, CSRF, rate limiting, and revocation. |
| Static HTML/JS Frontend | CodexMonarch | **REMOVE** | Superseded by ShieldCore AI's Next.js 16 + TypeScript + Tailwind v4 frontend. |
| Next.js 16 + Tailwind v4 + Zustand UI | ShieldCore AI | **REUSE** | Modern, responsive cybersecurity UI foundation. |
| SOC Dashboard & Copilot Panel | ShieldCore AI | **REFACTOR** | Re-purpose to display real DB scan metrics, explainable AI verdicts, and prevention playbooks. |
| 3D Globe / Digital Twin | ShieldCore AI | **REMOVE** | Decorative/SOC-specific; replaced by focused Scam Scanner, Evidence Cards, and Risk Gauges. |
