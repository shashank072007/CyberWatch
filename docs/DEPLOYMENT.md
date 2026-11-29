# Deployment architecture and readiness

## Prepared architecture

- **Frontend:** Vercel static build from `frontend/`, with SPA fallback and security response headers in `frontend/vercel.json`.
- **API:** Dockerized FastAPI service in `backend/Dockerfile`, health endpoint `/health`, migration command `alembic upgrade head`.
- **Database:** Managed PostgreSQL connected through `DATABASE_URL`; production startup rejects SQLite.
- **Secrets:** platform secret environment variables only; VirusTotal, URLhaus and AbuseIPDB credentials remain server-side.

Production runs on Vercel with Neon PostgreSQL. The application is available at https://cyberwatch-xi.vercel.app.

## Required production configuration

1. Create a managed Postgres database and the API service from the blueprint after cost approval.
2. Set `SECRET_KEY` to a random value of at least 32 characters, `ENVIRONMENT=production`, and `DATABASE_URL` to Postgres.
3. Set `CORS_ORIGINS` to a JSON array containing the final exact `https://` frontend origin.
4. Set API keys only if provider integrations are enabled; missing keys remain visible as unavailable.
5. Set one-time `ADMIN_EMAIL` and `ADMIN_PASSWORD`, then securely run `python -m app.cli bootstrap-admin --email ...` once. Remove the bootstrap password secret after creation.
6. Deploy the frontend with `VITE_API_URL=https://<api-host>/api/v1`.
7. Run migrations, verify `/health`, registration/login, CORS and PDF authorization, and make a consented provider query only with valid API credentials.
8. Configure database backup/retention in the managed database account and test recovery separately.

## Verification status

Production runs on Vercel with Neon PostgreSQL. The application is available at https://cyberwatch-xi.vercel.app.
