# CyberWatch user guide

This guide describes the checked-in application. External provider coverage depends on credentials configured by the operator. A missing source is shown as unavailable/inconclusive.

## Account access and dashboard

**Register and log in.** Use Register or Sign In in the top navigation. Public registration creates a regular member account; it cannot assign administrator privileges. The profile/dashboard shows the signed-in account and its server-backed history. Explain to an evaluator that roles are enforced by the API as well as the frontend. Password reset email is not implemented.

**User dashboard.** Sign in and open Dashboard. It shows stored submission/history data returned by the API. It is not a live threat landscape and does not fabricate charts from sample data. Counts depend on stored scans/reports and permissions.

## Threat scanner

Open **Analyze** and enter a URL, domain, or public IP. Consent is required before sending indicators to external threat-intelligence providers. CyberWatch submits values to provider APIs and does not fetch the entered web page.

The results show each provider's status and evidence. VirusTotal returns engine counts/reputation, URLhaus returns URL/host malware-distribution context, and AbuseIPDB checks a resolved public IP. AbuseIPDB is specifically IP reputation and is not proof that a domain's web content is malicious. `KEY_MISSING`, `RATE_LIMITED`, `AUTH_FAILED`, `OFFLINE` and `ERROR` are not clean results.

New scans use `cyberwatch-evidence-v3`. Green means low risk with supporting evidence, amber means suspicious, red means high risk and grey means inconclusive. The strongest supported signal determines the score. The result shows provider coverage and explains each finding. Historical scores retain their original algorithm and bands. The VirusTotal card distinguishes exact-URL results from hostname-only findings. If the verdict is inconclusive, read the provider messages for missing reports, quota limits, or unavailable sources.

The deployed URL classifier uses five lexical features. On a historical holdout of 1,463 examples it scored 0.751 F1 and 0.790 ROC-AUC. See the evaluation in backend/artifacts/phishing_metrics.json.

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
- The score follows versioned evidence rules. The model probability is shown separately.
- The deployed model uses five URL features. The validation report includes its measured performance on the current sample.
- Signed-in users can download attached assessment PDFs when authorized. Administrators can review pending validation warnings in Moderation.

See the [scoring methodology](docs/RISK_SCORING.md) and [deployment validation](docs/VALIDATION.md) for the decision rules, sample, metrics and limitations.
