# CyberWatch production validation

This page records the historical v1/v2 benchmark. The collection script for that benchmark expects the v2 deployment. Current scoring rules are in [the methodology](RISK_SCORING.md).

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

## Measured results

The completed run covered 30 verified phishing indicators, 30 legitimate controls and 1 inconclusive controls. The feed snapshot is identified by SHA-256 `94dbbcd791575777befeb9f3cb7dbc2b218241ed54cb26006eeeaada696cdb25d`.

| Sample and alert rule | TP | FP | FN | TN | Precision | Recall | F1 | FPR | FNR | Accuracy |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| All labeled, v1 Moderate+ | 0 | 1 | 30 | 29 | 0.0% | 0.0% | 0.0% | 3.3% | 100.0% | 48.3% |
| All labeled, v2 Moderate+ | 29 | 3 | 1 | 27 | 90.6% | 96.7% | 93.5% | 10.0% | 3.3% | 93.3% |
| All labeled, v1 High+ | 0 | 0 | 30 | 30 | — | 0.0% | 0.0% | 0.0% | 100.0% | 50.0% |
| All labeled, v2 High | 18 | 0 | 12 | 30 | 100.0% | 60.0% | 75.0% | 0.0% | 40.0% | 80.0% |
| All labeled, ML alone | 8 | 2 | 22 | 28 | 80.0% | 26.7% | 40.0% | 6.7% | 73.3% | 60.0% |
| Holdout, v1 Moderate+ | 0 | 0 | 15 | 15 | — | 0.0% | 0.0% | 0.0% | 100.0% | 50.0% |
| Holdout, v2 Moderate+ | 14 | 1 | 1 | 14 | 93.3% | 93.3% | 93.3% | 6.7% | 6.7% | 93.3% |
| Holdout, v1 High+ | 0 | 0 | 15 | 15 | — | 0.0% | 0.0% | 0.0% | 100.0% | 50.0% |
| Holdout, v2 High | 10 | 0 | 5 | 15 | 100.0% | 66.7% | 80.0% | 0.0% | 33.3% | 83.3% |
| Holdout, ML alone | 4 | 0 | 11 | 15 | 100.0% | 26.7% | 42.1% | 0.0% | 73.3% | 63.3% |

### Provider results

| Provider | Conclusive labeled scans | Flagged phishing | Flagged legitimate |
| --- | ---: | ---: | ---: |
| VirusTotal v3 | 60/60 | 27 | 1 |
| URLhaus (abuse.ch) | 60/60 | 1 | 0 |
| AbuseIPDB (IP reputation) | 57/60 | 2 | 1 |

The deployed model returned a prediction on all 61 scans. On the 60 labeled cases it detected eight phishing URLs and missed 22. AbuseIPDB returned four errors across the 61 scans, including three labeled cases. These errors were excluded from the provider-only matrix.

### Diagnostic examples

| Case | v1 | v2 | Check |
| --- | --- | --- | --- |
| 9568365 | LOW (6.1/100) | HIGH (90/100) | VirusTotal POTENTIALLY_MALICIOUS (6 malicious). URL-only model 7.4%. |
| 9568335 | LOW (5.9/100) | LOW (0/100) | VirusTotal NO_THREAT_DETECTED (0 malicious). URL-only model 49.8%. |
| www.rfc-editor.org | LOW (6.8/100) | MODERATE (25.9/100) | VirusTotal NO_THREAT_DETECTED (0 malicious). URL-only model 57.6%. |
| IANA reserved | LOW (2.1/100) | UNKNOWN | VirusTotal INCONCLUSIVE (0 malicious). URL-only model 7.4%. |

The high-risk example illustrates the dilution fix. The low-risk phishing miss had no provider detections despite affirmative harmless engine votes. The three amber false positives were RFC Editor (model only), Rust (IP reputation and model), and Go (one VirusTotal malicious vote). These observations remain visible in the metrics. The thresholds were kept fixed after inspecting the holdout.

## Production moderation and regression checks

- PDF reports downloaded and verified: 18. Pending warnings: 18. Newly published from this run: 0. The other 12 phishing cases lacked a corroborating current high-risk URL finding and were skipped.
- Existing public warnings and v1 assessments remained accessible. Anonymous draft requests returned 403 and anonymous PDF requests returned 401. The validation user received 403 on administrator access. The pending queue requires an authorized administrator to approve publication.
- Backend 96 tests passed. Frontend 16 tests passed. Frontend lint, production build, Python compilation and isolated Alembic upgrade to the existing head passed.
- Production release: [CyberWatch](https://cyberwatch-xi.vercel.app/). No new environment variable or database migration was required for the app.
