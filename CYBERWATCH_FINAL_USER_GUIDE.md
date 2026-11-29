# CyberWatch user guide

This guide describes the checked-in application. External provider coverage depends on credentials configured by the operator. A missing source is shown as unavailable/inconclusive.

## Account access and dashboard

**Register and log in.** Use Register or Sign In in the top navigation. Public registration creates a regular member account; it cannot assign administrator privileges. The profile/dashboard shows the signed-in account and its server-backed history. Explain to an evaluator that roles are enforced by the API as well as the frontend. Password reset email is not implemented.

**User dashboard.** Sign in and open Dashboard. It shows stored submission/history data returned by the API. It is not a live threat landscape and does not fabricate charts from sample data. Counts depend on stored scans/reports and permissions.

## Threat scanner

Open **Analyze** and enter a URL, domain, or public IP. Consent is required before sending indicators to external threat-intelligence providers. CyberWatch submits values to provider APIs and does not fetch the entered web page.

The results show each provider's status and evidence. VirusTotal returns engine counts/reputation, URLhaus returns URL/host malware-distribution context, and AbuseIPDB checks a resolved public IP. AbuseIPDB is specifically IP reputation and is not proof that a domain's web content is malicious. `KEY_MISSING`, `RATE_LIMITED`, `AUTH_FAILED`, `OFFLINE` and `ERROR` are not clean results.

The score is an evidence-weighted heuristic from 0 to 100. Bands are Low (0–20), Moderate (21–40), Elevated (41–60), High (61–80), and Critical (81–100). Provider coverage and contributing/negative findings are shown. No conclusive observations produce `UNKNOWN` and no score. This is not a probability, safety guarantee, or security certification.

URL feature values are lexical observations only. They do not mean CyberWatch inspected the page, redirects, TLS or DNS. The app currently reports the ML model as `NOT_CONFIGURED`; no phishing probability is emitted until real dataset training and evaluation has been completed.

## Website reputation details

After scanning, check the separate consent box and select **Check domain reputation**. This is an owner/admin-only stored assessment action and queries RDAP, passive DNS records (A, AAAA, MX, NS, TXT, CNAME, SPF and DMARC where available) and TLS certificate metadata. It resolves the domain and rejects private/mixed-address answers before connecting to a pre-resolved public IP for TLS. It does not fetch page content or follow redirects.

Raw observations are distinct from risk interpretation. Missing RDAP fields may reflect registry limitations or privacy redaction. A valid certificate or ordinary DNS configuration does not establish that a site is safe. IP-only scans cannot receive domain registration analysis.

## Brand comparison

The scanner compares domain labels with active administrator-verified records using normalized Unicode/IDNA, common confusable mappings, brand keywords and character similarity. The result is a suspected lead for human review, never automatic confirmation. Exact official domains, subdomains and recorded legitimate variants are excluded. The registry has no built-in official brands.

## Security reports

Select **Download security report (PDF)** for the signed-in owner’s assessment. The deterministic PDF is assembled from stored provider evidence, scoring, URL features, optional domain observations and brand comparisons. It marks checks that were not performed. No LLM is required and no unsupported provider result is generated. Anonymous scans cannot download private reports; sign in as the scan owner or an administrator.

## Community warnings

Browse Community Warnings for approved/published entries. Members can submit a warning from Report Threat, review their submissions, and flag reports. Pending reports are not public. Provider analysis is optional and requires explicit external-sharing consent. Moderators decide publication separately from provider classifications.

## Administrator console

Administrators can review reports/flags and provider evidence, moderate or remove reports, manage accounts, inspect audit events and review provider configuration. **Verified brands** allows creating, editing and soft-deactivating official-domain records. Add a source that verifies ownership; do not enter guesses. Brand changes are recorded in audit logs.

## What to tell an evaluator

- A provider's lack of detections is not proof of safety.
- AbuseIPDB describes IP-level reports; it does not inspect the entire domain.
- Domain observations are opt-in and are made only after public-address resolution checks.
- The score is an explainable weighted heuristic, not a calibrated probability.
- ML feature extraction exists, but a trained model is not currently installed because the dataset could not be retrieved in the development environment.
- Automated tests use mocks. Live provider access, dataset-based model metrics and public deployment have not been verified.
