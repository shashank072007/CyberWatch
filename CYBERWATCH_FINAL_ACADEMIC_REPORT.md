# CyberWatch — Final Academic Evaluation Report

**Project type:** Community threat-intelligence and website risk assessment platform  
**Evaluation date:** 29 November 2026

## Abstract

CyberWatch is a web application that combines multiple external reputation providers with member reports and administrator moderation. The Phase 2 work extends the existing React/FastAPI platform with an AbuseIPDB adapter, persistent scan-assessment records, transparent evidence-weighted scoring, lexical URL feature extraction, administrator-verified brand comparison, optional RDAP/DNS/TLS observations and deterministic PDF reports. The application distinguishes provider evidence from community decisions and reports unavailable sources as inconclusive.

## Problem and objectives

Users often receive suspicious links without an accessible way to compare reputation evidence or report it for community review. CyberWatch aims to offer one interface for provider lookups, explanation of findings, secure account/report workflows and auditable moderation. Core objectives are accurate attribution, explicit consent, SSRF-aware handling, understandable results and reproducible backend behavior.

## Architecture and technology

The browser interface uses React 19, Vite, Tailwind CSS, React Router and Axios. The API uses FastAPI/Pydantic, SQLAlchemy, Alembic, JWTs and SQLite in local development. Production configuration requires PostgreSQL. External services are accessed by server-side adapters. Per-provider results are stored separately and grouped by a durable assessment row; an additive migration preserves existing rows.

## Implemented capabilities

- **VirusTotal:** URL reputation adapter with detection statistics and explicit missing-key, authentication, rate-limit and availability states.
- **URLhaus:** URL lookup and host context with malware metadata and explicit failure states.
- **AbuseIPDB:** public IP confidence/reports/country/ISP/last-report details. Domain resolution must be public-only; results are labeled IP reputation and not domain proof.
- **Assessment:** lexical URL attributes, versioned `cyberwatch-evidence-v1` weighted score, source coverage, negative findings and UNKNOWN when evidence is insufficient.
- **Domain intelligence:** consented RDAP, DNS types including SPF/DMARC, and certificate/TLS details. Domain lookups are stored on the owned assessment. The request does not fetch submitted page content.
- **Brand matching:** normalized Unicode/IDNA and confusable-aware similarity against administrator-verified brands. Similarity is a suspected review lead. No brand list is invented or preloaded.
- **Security reports:** deterministic PDF from stored structured evidence with missing checks/limitations disclosed.
- **Community operations:** registration/login, report submission/history, flags, moderation, account management and audit trail from the Phase 1 base.
- **Presentation:** global light/white enterprise palette, restrained controls, keyboard focus and reduced-motion handling.

## AI/ML implementation status

The API has a real artifact-loading path and the repository has a training/evaluation script targeting the UCI Machine Learning Repository Phishing Websites dataset (327; DOI `10.24432/C51W2X`; CC BY 4.0). The script is configured to compare logistic regression with Random Forest, calibrate the selected model and report precision, recall, F1, ROC-AUC and confusion matrix on a stratified holdout.

The dataset download failed because DNS/network access was unavailable, and no model artifact or evaluation result was produced. Therefore the current model status is `NOT_CONFIGURED`; no model predictions or metrics are claimed. The UCI dataset is historical (donated 2015), and lacks domain IDs needed for a domain-aware split. A successful local training run and further contemporary evaluation remain necessary before calling this a genuinely deployed ML detector.

## Risk methodology

`cyberwatch-evidence-v1` combines source-specific weights and records a score from 0 to 100. The bands are Low (0–20), Moderate (21–40), Elevated (41–60), High (61–80) and Critical (81–100). Same-source repeated evidence is collapsed. Missing sources are excluded and coverage is shown; without conclusive inputs the score is `null` / `UNKNOWN`. The score is a heuristic, not a probability or assurance. Freshness decay and domain age/DNS/TLS anomaly weights are not implemented yet.

## Testing and validation

The earlier Phase 1 baseline was 68 backend tests and 8 frontend tests. The expanded suite covers providers, authorization, URL validation, features, risk scoring, brands, mocked domain-intelligence, report PDFs, admin workflows and the end-to-end member/moderator workflow.

- Backend: **81 passed** (mocked HTTP/resolver/TLS; one upstream Starlette/httpx deprecation warning).
- Frontend: **11 passed**.
- Vite production build: passed.
- Python compile check: passed.
- Oxlint: passed with no warnings after separating the auth hook and making initial report loading cancellation-safe.
- Alembic: upgrade → downgrade → upgrade passed on a disposable SQLite database. Existing local databases were not modified in this smoke test.
- Live provider integrations, dataset training, Bandit/pip-audit/Semgrep/OWASP ZAP and public deployment: not verified.

## Security assessment

Implemented controls include password hashing, JWT expiry, backend role checks, report ownership checks, input normalization, rejection of private/loopback/link-local/metadata destinations, bounded provider response bodies, timeouts, no redirect following, HTTPS CORS policy in production, security headers and audit logging. AbuseIPDB and TLS connections use checked public IPs. Remaining risks include browser localStorage tokens, per-process rate-limit/cache state, dependency audit results not collected, evolving DNS/RDAP behavior and the unverified production environment. This is not a penetration test or certification; see `docs/SECURITY_ASSESSMENT.md`.

## Deployment

Docker, Render and Vercel configuration is prepared. No hosting account credentials were supplied, and a managed database/web service can incur cost; no resources were provisioned. Consequently there is no verified public URL or public health-check endpoint. Production PostgreSQL, exact CORS origins, secrets, migrations, backups and end-to-end hosted verification remain pending.

## Known limitations and future work

1. Retrieve the licensed dataset in a network-enabled environment, run the training script, retain provenance, and assess against a more current domain/time-separated dataset.
2. Obtain and securely configure provider keys, then make consented live integration checks.
3. Add freshness decay, DNS/TLS/domain-age scoring, source-correlation analysis and a robust evaluation of scoring false positives.
4. Move rate limiting/cache to shared storage for multiple API instances; consider secure HttpOnly session cookies with CSRF protections.
5. Run dependency/SAST/DAST security tools and fix findings.
6. Deploy only after approval for any hosting charges and account access; then verify a real HTTPS URL and recovery process.

## Differentiation

CyberWatch keeps provider data, IP reputation, heuristic score, potential brand matches and community moderation separate. This separation lets users see where each conclusion came from instead of presenting a single unsupported “AI says malicious” label.
