# 🛡️ ScamShield AI — Detect, Explain & Prevent Digital Scams

<p align="center">
  <img src="frontend/public/logo.png" alt="ScamShield AI Logo" width="96" />
</p>

**ScamShield AI** is a unified, explainable AI-powered digital scam detection, risk assessment, and prevention platform built for the **AI Scam Shield** problem statement. It unifies recruitment fraud verification (**CodexMonarch**) and modern cybersecurity threat intelligence UI (**ShieldCore AI**) into a single, production-ready, independently deployable platform.

---

## 🌐 Live Deployments

- **Frontend (Vercel)**: https://sphoorthy-hackathon-promptwar.vercel.app/
- **Backend API (Render)**: https://sphoorthy-hackathon-promptwar-1.onrender.com
- **API Health Check**: https://sphoorthy-hackathon-promptwar-1.onrender.com/api/health
- **1-Click Demo**: Available directly on the login screen via **Try Demo Account (1-Click)** (`POST /api/auth/demo`).

---

## 🏆 Hackathon & Organizer Details

- **Event**: **PromptWars x Sphoorthy Engineering College**
- **Organizer / Partner**: Organized in collaboration with **Sphoorthy Engineering College** and powered by **Hack2Skill**
- **Format**: Virtual Solo AI Hackathon (`#PromptWars` `#Hack2Skill` `#GoogleForDevelopers` `#SphoorthyEngineeringCollege` `#GenerativeAI`)
- **Problem Statement**: *AI Scam Shield: Detect, Explain & Prevent Digital Scams*
- **Participant**: Shivang Saxena

---

## ✨ Key Capabilities

1. **Universal Scam Scanner**:
   - Auto-detects content type or lets users manually select: **Phishing / SMS**, **URL / Website**, **Recruitment Offer**, **Email / `.eml`**, and **Fake Offer / QR**.
   - Supports plain text, raw email headers, URLs, and **PDF / PNG / JPEG** offer-letter uploads (with `pdfplumber` and `pytesseract` OCR).
2. **Evidence-Driven Risk Engine (`0–100`)**:
   - Deterministic + heuristic indicators across 5 pipelines (`Low Risk`, `Caution`, `Moderate Risk`, `High Risk`, `Critical Risk`, and `Inconclusive`).
   - Distinguishes **Risk Score**, **Model Confidence**, **Evidence Reliability**, and **Verification Status**.
   - Every indicator includes severity, detection method, source, score contribution, and exact evidence snippets.
3. **Explainable AI & Threat Intel Provenance**:
   - Structured 6-part explanation: *What was analyzed*, *Suspicious indicators*, *Supporting evidence*, *Why it matters*, *What could not be verified*, and *Recommended next steps*.
   - Optional integrations for **Google Safe Browsing**, **VirusTotal**, and **URLhaus** — explicitly reporting `unavailable` when unconfigured rather than fabricating results.
4. **Prevention Center & Interactive Incident Playbooks**:
   - Actionable checklists for users who clicked a link, shared an OTP, transferred money, uploaded ID documents, or installed a suspicious app.
   - Includes official India reporting guidance (**National Cyber Crime Reporting Portal** `cybercrime.gov.in` and Helpline **1930**).
5. **Real-Data Security Dashboard & Scan History**:
   - Live metrics and Recharts category breakdown backed by the database.
   - Paginated, category-filterable scan history with PII-redacted previews (`[REDACTED_CODE]`, `[REDACTED_EMAIL]`).

---

## 🏗️ Architecture & Tech Stack

| Layer | Technology |
| :--- | :--- |
| **Frontend** | Next.js 16 (App Router, Turbopack), React 19, TypeScript, Tailwind CSS v4, Framer Motion, Recharts, Lucide Icons |
| **Backend** | Python 3.12, FastAPI, Pydantic v2, Uvicorn |
| **Database & Migrations** | SQLAlchemy 2.0 ORM, Alembic (SQLite for dev/test, PostgreSQL for production) |
| **Authentication & Security** | Argon2id (`argon2-cffi`), SHA-256 opaque session tokens, `HttpOnly` / `SameSite` cookies + `Bearer` fallback, CSRF tokens, sliding-window rate limiting, SSRF guard |
| **Document / OCR Processing** | `pdfplumber`, `pypdf`, `Pillow`, `pytesseract` (lazy-loaded with graceful fallback) |

### Project Structure
```text
ScamShield-AI/
├── backend/
│   ├── alembic/               # Alembic migration environment
│   ├── app/
│   │   ├── core/              # config, database, ORM models, security, rate_limit
│   │   ├── engine/            # detectors, explainer, orchestrator, schemas
│   │   ├── routers/           # auth, scans, dashboard, incidents
│   │   ├── services/          # ssrf_guard, threat_intel, document_engine
│   │   └── main.py            # FastAPI entrypoint
│   ├── tests/                 # pytest suite + synthetic corpus evaluation
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── public/logo.png        # ScamShield AI emblem
│   └── src/
│       ├── app/               # layout, globals, main page
│       ├── components/        # ScanResultView
│       └── services/          # Typed API client
├── docs/                      # SOURCE_AUDIT, REUSE_MATRIX, MERGE_STRATEGY, ARCHITECTURE_DECISIONS
├── docker-compose.yml
├── render.yaml
├── Dockerfile
├── .env.example
└── FINAL_IMPLEMENTATION_REPORT.md
```

---

## 🔒 Security Controls

- **SSRF & DNS Rebinding Protection** (`backend/app/services/ssrf_guard.py`): Blocks `localhost`, private/reserved IPv4/IPv6 ranges, link-local/metadata IPs (`169.254.169.254`), `.local`/`.internal` hostnames, and non-HTTP(S) schemes; never directly fetches arbitrary user-submitted URLs.
- **Upload Hardening** (`backend/app/services/document_engine.py`): Validates magic bytes against declared MIME types (`PDF`, `PNG`, `JPEG`), enforces a 5 MB limit, and sanitizes filenames.
- **Auth & Data Isolation**: Passwords hashed with Argon2id; user-scoped queries ensure users can only access their own scans, history, and incident records.
- **Privacy Redaction**: Sensitive OTP-like digit sequences and emails are redacted in stored scan previews.

---

## 🚀 Local Development

### 1. Backend (FastAPI)
```bash
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### 2. Frontend (Next.js)
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:3000`.

### 3. Docker Compose (Backend + PostgreSQL)
```bash
docker compose up --build
```

---

## 🧪 Testing

```bash
# Backend tests (auth, user isolation, SSRF guard, MIME spoofing, synthetic corpus evaluation)
cd backend
pytest -v

# Frontend lint & production build
cd frontend
npm run lint
npm run build
```

---

## 📄 Documentation

- [Source Code Audit](docs/SOURCE_AUDIT.md)
- [Component Reuse Matrix](docs/REUSE_MATRIX.md)
- [Merge Strategy](docs/MERGE_STRATEGY.md)
- [Architecture Decisions](docs/ARCHITECTURE_DECISIONS.md)
- [Final Implementation Report](FINAL_IMPLEMENTATION_REPORT.md)
