# Security assessment (source review, 2026-11-29)

This is an engineering review, not a penetration test, certification or claim of zero vulnerabilities.

## Controls present

- Password hashing, expiring JWTs, role-based backend dependencies, admin auditing and private analysis/report ownership checks.
- Public registration cannot assign an admin role. Sensitive admin functions are server-protected.
- Indicator validation rejects localhost/private/link-local/metadata targets, malformed authority values and legacy numeric IP forms.
- Provider HTTP clients use timeouts, response-size bounds and disabled redirects. Provider errors do not imply a clean result.
- AbuseIPDB domain resolution rejects private/mixed DNS answers and sends only one validated public address.
- On-demand TLS uses pre-resolved public IP addresses (pinned connection), verifies the domain certificate and does not follow user URL redirects or fetch page content.
- Report PDF is rendered from stored structured evidence; report reads require owner/admin access or publication.
- CORS is configured from exact origins; security headers include CSP, frame and content-type controls.
- `.env` files and local DBs are ignored by git patterns; provider keys remain backend-side.

## Residual risks / incomplete checks

- In-memory rate limits and provider cache are per-process; multi-instance deployments need a shared store.
- Browser JWTs are stored in local storage. A successful XSS could expose a token; HttpOnly cookies/CSRF design is future work.
- No live OWASP ZAP, Semgrep, Bandit or dependency-audit report was produced in this run. Frontend Oxlint passes without warnings.
- The original migration dynamically creates current metadata; migration lineage should be reviewed before applying to a manually created unversioned production DB.
- DNS/TLS/RDAP checks use external resolvers/registries and have operational dependencies; observations can be unavailable or privacy-redacted.
The deployed URL classifier uses five lexical features. On a historical holdout of 1,463 examples it scored 0.751 F1 and 0.790 ROC-AUC. See the evaluation in backend/artifacts/phishing_metrics.json.
- No public deployment has been run, so production CORS, TLS termination, backups, platform logging and database recovery are unverified.
Production runs on Vercel with Neon PostgreSQL. The application is available at https://cyberwatch-xi.vercel.app.

## Security test evidence

Backend SSRF tests cover local/private targets, alternative numeric IPv4 forms, IPv4-mapped loopback, credentials, malformed ports and invalid authorities. Authorization tests cover private scans/reports and admin routes. Provider tests mock auth, rate-limit, malformed payload and offline states. Domain and PDF tests use mocked resolver/transport/probe results. See current automated test report; mocks are test evidence only and do not verify live integrations.

See the [scoring methodology](RISK_SCORING.md) and [deployment validation](VALIDATION.md) for the decision rules, sample, metrics and limitations.
