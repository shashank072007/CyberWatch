# Deployment architecture and readiness

## Prepared architecture

- **Frontend:** Vercel static build from `frontend/`, with SPA fallback and security response headers in `frontend/vercel.json`.
- **API:** Dockerized FastAPI service in `backend/Dockerfile`, health endpoint `/health`, migration command `alembic upgrade head`.
- **Database:** Managed PostgreSQL connected through `DATABASE_URL`; production startup rejects SQLite.
- **Secrets:** platform secret environment variables only; VirusTotal, URLhaus and AbuseIPDB credentials remain server-side.

`render.yaml` is a deploy blueprint. Selecting/provisioning its service and database may incur charges. Nothing has been provisioned or deployed. Explicit cost approval and access to the hosting accounts are required before resource creation. The frontend also needs a Vercel project/account and `VITE_API_URL` set to the eventual API base URL.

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

No Render or Vercel account connection is available in this workspace. The local checkout has no Git repository/remote, and the connected GitHub account has no owned CyberWatch repository. The available Sites publisher can deploy static sites or Cloudflare Worker bundles, but cannot host this FastAPI/PostgreSQL stack as-is. No hosting resources were created, no production database was provisioned, no live health endpoint is available and no public URL can be claimed. The Docker CLI is also unavailable, so a local container image build could not be checked.
