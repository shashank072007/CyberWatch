# CyberWatch

CyberWatch is a community threat-intelligence application for checking submitted URLs and domains, reviewing provider evidence, and publishing moderated community warnings. It combines external reputation data with transparent, versioned scoring and on-demand domain observations.

## Current implementation

- React 19, Vite, Tailwind CSS, React Router, Axios frontend with a restrained white/light theme.
- FastAPI, SQLAlchemy, Alembic backend with JWT authentication, role checks and additive scan/brand schema.
- VirusTotal, URLhaus and AbuseIPDB provider adapters. Credentials are read only by the backend. Missing credentials and unavailable sources are explicit inconclusive states.
- AbuseIPDB is queried for a public IP address only. Domain resolution rejects private/mixed answers; an IP reputation finding is not treated as proof that a complete domain is malicious.
- Scans store per-source results under a scan assessment, URL lexical features, versioned evidence score and any verified-brand comparisons.
- Optional owner-triggered RDAP, DNS and TLS observations are stored on a scan. DNS resolution is checked for public addresses, and the TLS connection is pinned to one of those resolved addresses.
- Deterministic PDF reports are built from stored evidence and require scan ownership, admin access, or a published community report.
- Administrators can manage verified brand records; no official brands are preloaded without a verification source.

**ML status:** URL feature extraction is implemented. A reproducible training script targets the CC BY 4.0 UCI Phishing Websites dataset, but the dataset could not be retrieved in this environment and no model has been trained or installed. The API therefore returns `NOT_CONFIGURED` and never fabricates a prediction. See [ML and dataset status](docs/ML_MODEL.md).

## Architecture

```mermaid
flowchart LR
  UI[React client] -->|JWT / consent| API[FastAPI]
  API --> DB[(SQLite local / PostgreSQL deployment)]
  API --> VT[VirusTotal]
  API --> UH[URLhaus]
  API --> AIP[AbuseIPDB]
  API --> DI[RDAP / DNS / pinned TLS]
  API --> RS[Explainable score + verified-brand match]
  RS --> DB
  DB --> PDF[Deterministic PDF report]
```

## Requirements

- Python 3.11+
- Node.js 20+
- SQLite for local development; PostgreSQL is required when `ENVIRONMENT=production`.

## Local setup

### Backend (PowerShell)

```powershell
cd backend
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
# Set SECRET_KEY. Add provider keys only if you have them.
alembic upgrade head
uvicorn app.main:app --reload
```

API docs: `http://localhost:8000/docs`; health: `http://localhost:8000/health`.

### Frontend

```powershell
cd frontend
npm ci
Copy-Item .env.example .env
npm run dev
```

Frontend `VITE_API_URL` defaults to `http://localhost:8000/api/v1`.

## Environment variables

Set these in `backend/.env` or deployment secrets. Do not put provider keys in frontend `VITE_*` variables.

| Variable | Purpose |
| --- | --- |
| `SECRET_KEY` | JWT signing key; use a unique random value. |
| `DATABASE_URL` | Local SQLite or production PostgreSQL URL. |
| `CORS_ORIGINS` | JSON array of exact frontend origins. |
| `VIRUSTOTAL_API_KEY` | Optional VirusTotal v3 API key. |
| `URLHAUS_API_KEY` | Optional URLhaus Auth-Key. |
| `ABUSEIPDB_API_KEY` | Optional AbuseIPDB API key. |
| `ENVIRONMENT` | Set to `production` for deployment; production checks reject development secrets, local CORS and SQLite. |
| `ADMIN_PASSWORD` | Temporary secret for the one-time CLI admin bootstrap command. |

No provider keys are included. With missing keys, providers return `KEY_MISSING` and scanning remains inconclusive where evidence is insufficient.

## Database and migrations

Existing SQLite files are retained. Apply additive changes with `alembic upgrade head` from `backend/`. A Phase 2 migration adds scan assessment envelopes, provider-to-scan references and verified-brand records. It does not migrate legacy provider rows into assessment envelopes; those older rows remain accessible through the existing analysis API.

The initial historical migration uses `Base.metadata.create_all`, which is not an immutable schema snapshot. The Phase 2 migration contains existence checks for fresh databases and databases already stamped at the initial revision. Review migration state before applying to a manually created, unversioned production database.

## API overview

- `POST /api/v1/analysis/url` — consented provider scan, lexical features, risk assessment and verified-brand comparisons.
- `POST /api/v1/analysis/{assessment_id}/domain-intelligence` — owner/admin on-demand RDAP, DNS and TLS lookups; requires separate consent.
- `GET /api/v1/analysis/{assessment_id}/report.pdf` — evidence-based PDF, private to the scan owner/admin unless its report is published.
- `GET /api/v1/analysis/{analysis_id}` — owner/admin or public published report access.
- `GET|POST|PATCH|DELETE /api/v1/admin/brands` — admin-only verified-brand lifecycle (deletion is soft deactivation).
- Authentication, users, community reports, admin moderation, provider status and audit endpoints are documented in OpenAPI.

## Risk scoring

Scoring version `cyberwatch-evidence-v1` uses weighted, source-specific observations. The score is not a probability. Repeated records from the same source are collapsed; unavailable or missing sources do not add risk. If no conclusive evidence is available, the score is `null` and classification is `UNKNOWN`. Current inputs are VirusTotal, URLhaus, AbuseIPDB (IP-only reputation), an installed ML prediction if present, and matches against active administrator-verified brands. See [risk methodology](docs/RISK_SCORING.md).

## ML training

The script in `backend/training/train_phishing_model.py` cleans exact duplicate rows, compares logistic regression and Random Forest, calibrates the selected Random Forest, evaluates a stratified holdout and writes a model plus metrics. Training needs the official UCI ARFF dataset and the declared scientific Python packages. It reports that the split is not domain-aware because the tabular source has no domain identifiers. Do not claim a prediction until the script has completed and an artifact is installed. Dataset provenance, limitations and installation instructions are in [ML documentation](docs/ML_MODEL.md).

## Tests and checks

```powershell
cd backend
python -m pytest -q
cd ..\frontend
npm test
npm run build
npm run lint
```

Provider, DNS, TLS and report tests use deterministic mocks. No live provider checks were used in the verified test run. Oxlint completes without warnings. See the final security assessment for checks that still require connected deployment services or external scanners.

## Deployment preparation

Deployment files are in `render.yaml`, `backend/Dockerfile` and `frontend/vercel.json`. Production requires PostgreSQL, strong secrets, exact CORS origins, valid provider keys if those integrations are expected, and an authorized hosting account. Deployment and a public URL have **not** been verified. Hosting may incur cost, so no resources have been provisioned.

See [deployment architecture](docs/DEPLOYMENT.md), [security assessment](docs/SECURITY_ASSESSMENT.md), [technical architecture](docs/TECHNICAL_ARCHITECTURE.md), [user guide](CYBERWATCH_FINAL_USER_GUIDE.md), and [academic report](CYBERWATCH_FINAL_ACADEMIC_REPORT.md).
