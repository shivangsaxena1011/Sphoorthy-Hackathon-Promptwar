# Source Code Audit: CodexMonarch & ShieldCore AI

## 1. Source Project 1: CodexMonarch (`CodexMonarch-Promptwar-Hackathon`)
- **Backend**: Python 3 / FastAPI (`uvicorn`, `pydantic`, `python-multipart`).
- **Database**: Raw SQLite (`core/database.py`, `core/migrations.py`).
- **Document & OCR**: `pdfplumber`, `pypdf`, `Pillow`, `pytesseract`, `reportlab` in `services/document_engine.py`, `services/pdf_generator.py`.
- **Security**: `cryptography`, `core/security.py`, `core/audit.py`, `routers/auth.py`, `routers/security_router.py`.
- **Domain Routers**: `offers.py`, `fraud.py`, `documents.py`, `credentials.py`, `organizations.py`, `placement.py`, `registry.py`, `compensation.py`, `analytics.py`.
- **Frontend**: Static HTML/CSS/JS (`frontend/index.html`, `frontend/static/css`, `frontend/static/js`).
- **Tests**: `tests/test_acceptance_suite.py`, `tests/test_audit_gaps.py`, `tests/test_promptwars_integration.py`, `tests/test_security_audit.py`.
- **Deployment**: `Dockerfile`, `docker-compose.yml`, `render.yaml`, `start.ps1`.

## 2. Source Project 2: ShieldCore AI (`shieldcore-ai`)
- **Frontend**: Next.js `16.2.11` (App Router), React `19.2.4`, TypeScript `5`, Tailwind CSS v4 (`@tailwindcss/postcss`), `zustand` `5.0.14`, `recharts` `3.10.0`, `framer-motion`, `lucide-react`, `three`.
- **State & Services**: `src/store/cyberStore.ts`, `src/services/copilotService.ts`.
- **UI Components**: `src/components/views/` (`ExecutiveView.tsx`, `SocDashboardView.tsx`, `KnowledgeGraphView.tsx`, `LoginView.tsx`, `MfaView.tsx`, `OnboardingView.tsx`, `TimeMachineView.tsx`, `OtherViews.tsx`), `CopilotPanel.tsx`, `CyberGlobe.tsx`, `ThreeDigitalTwin.tsx`.
- **Backend**: None (client-side Next.js application).
- **Deployment**: Vercel-compatible Next.js build (`next build`).
