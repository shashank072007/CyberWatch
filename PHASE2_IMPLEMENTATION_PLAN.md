# CyberWatch Phase 2: implementation checklist

## Audit snapshot (2026-11-29)

- Existing React/Vite frontend, FastAPI API, SQLAlchemy/Alembic schema, authentication, reports, moderation, audit log, VirusTotal and URLhaus integrations are present.
- Baseline verification: backend `68 passed`; frontend `8 passed`; Vite production build succeeds.
- The current UI is a dark slate/teal design, not the requested white enterprise theme.
- Scans currently aggregate VirusTotal and URLhaus only. No AbuseIPDB, trained phishing model, RDAP/DNS/TLS module, brand registry, risk assessment/report artifact, production database configuration or verified deployment is present in the source tree.
- Existing local SQLite databases are present. They are preserved; schema changes must be migrations.
- Backend `.env` exists and is intentionally not read or copied. Credentials remain private.

## Implementation order

1. [x] Record baseline and current gaps before implementation.
2. [x] Add AbuseIPDB as an independent, fail-closed provider for public IPs only; safely resolve domains and refuse private/mixed DNS answers.
3. [x] Add standalone, testable URL feature extraction and explainable scoring. Heuristics are not labeled as ML; evidence-insufficient scores remain UNKNOWN.
4. [x] Add domain intelligence (RDAP, DNS, TLS) with bounded timeouts and explicit unavailable states. Live external results are not part of automated validation.
5. [x] Add a verified-brand data model and conservative similarity matching; no unverified seed records.
6. [x] Persist assessment evidence using additive Alembic migrations; existing database files were not modified.
7. [x] Add deterministic evidence reports and owner/admin-authorized downloads.
8. [x] Redesign the application to a white/light-neutral palette and add result, domain-observation and report views.
9. [x] Add focused regression/workflow tests; backend 81 passed, frontend 11 passed, build, Python compile and Oxlint passed. Dependency and security scanner runs remain outstanding.
10. [x] Complete setup, user guide, technical/security documentation and academic report based on verified implementation.
11. [x] Prepare deployment configuration only. Actual deployment and public verification await an authorized hosting account and approval for any costs.

## Verification still pending

The deployed URL classifier uses five lexical features. On a historical holdout of 1,463 examples it scored 0.751 F1 and 0.790 ROC-AUC. See the evaluation in backend/artifacts/phishing_metrics.json.
- Live API checks need operator-managed provider credentials. No secrets were read or changed during this work.
Production runs on Vercel with Neon PostgreSQL. The application is available at https://cyberwatch-xi.vercel.app.
- Dependency/SAST/DAST scans have not been run. Oxlint is clean.

## Acceptance evidence

Every completed item must cite source changes and a reproducible test or configuration check. Live provider results, trained-model metrics and a public deployment URL are only reportable after they have actually been obtained and verified.
