# CyberWatch production validation

## Protocol

The sample comes from PhishTank's verified-online CSV snapshot downloaded on 2 December 2026. Entries had been verified within 72 hours at selection. The sampler takes one HTTP(S) indicator per hostname and excludes query strings and credential-bearing URLs. Controls are official homepages for established public institutions and open-source projects. A reserved `.invalid` hostname is an inconclusive control and excluded from binary detection metrics.

The live run uses CyberWatch's existing consented reputation checks. No phishing URL is opened. VirusTotal is queried for existing analyses only. URLhaus and AbuseIPDB add URL/host and IP context respectively. Domain TLS inspection is excluded. PhishTank supplies ground truth, not a score input. Per-case evidence, feed IDs, verification and collection dates, predictions and both scores are preserved in ignored local data files.

The runner alternates phishing and legitimate controls to reduce time and quota bias. Alternating case pairs are reserved for the holdout. The v2 rules were frozen before the live evaluation. Both versions are replayed against the same live observations, using the original v1 implementation from Git. An alert is either Moderate-or-higher or High-or-higher, depending on the comparison. Unknown counts as no alert in the end-to-end metrics and is also tabulated separately. Provider metrics use only conclusive observations and list coverage. Precision is undefined when no positives are predicted.

## Reproducibility

1. Download the authorized PhishTank `online-valid.csv.gz` snapshot into ignored `backend/data/validation-feed.gz`.
2. Run `backend/.venv/Scripts/python.exe backend/training/validate_deployment.py` from the repository root with an authorized CyberWatch validation-account token supplied separately as `CYBERWATCH_VALIDATION_TOKEN`. The script uses the owned deployment and limits scan requests.
3. Run `backend/.venv/Scripts/python.exe backend/training/evaluate_validation.py`. Read `backend/data/validation-results.json` and `backend/data/validation-metrics.json`.
4. Use the pending-warning workflow only for appropriately authorized cases. It requires current verified source metadata and a corroborating high-risk direct URL finding. PDF downloads and submission outcomes are recorded in `backend/data/validation-warnings.jsonl`.

## Limits

This is a small convenience sample from a single feed snapshot. Unique hostnames can still belong to the same phishing campaign. Selecting well-known homepages understates the difficulty of checking legitimate long paths, shared hosts and compromised sites. PhishTank and reputation vendors can share upstream observations, so agreement does not imply statistical independence. The run measures phishing on an existing reputation lookup, with no separate malware benchmark. Model inference uses the unchanged lexical artifact and remains a screening cue.

Source and protocol references: [PhishTank developer data](https://phishtank.org/developer_info.php), [URLhaus Community API](https://urlhaus.abuse.ch/api/), [OpenPhish feed options](https://openphish.com/phishing_feeds.html). OpenPhish was reviewed as an alternate source and was not added to this run.
