# Risk scoring methodology

Algorithm version: `cyberwatch-evidence-v1`.

## Evidence inputs and weights

| Source | Weight | Value source |
| --- | ---: | --- |
| VirusTotal | 0.30 | Provider detection-derived score (0–100). |
| URLhaus | 0.25 | 95 for a direct listed malicious URL; 0 for a conclusive no-match. Host-context suspicious results are represented by their provider score. |
| AbuseIPDB | 0.20 | Abuse confidence score for a public IP only. |
| Installed calibrated ML | 0.10 | Model phishing probability converted to a 0–100 signal. Currently unavailable. |
| Verified-brand similarity | 0.15 | Similarity above the review threshold attenuated to a maximum 65 signal; it is not a confirmed malicious verdict. |

For each available source, CyberWatch retains only its strongest observation. The score is the weighted mean of conclusive available source signals, rounded to one decimal. Weights are renormalized over the evidence actually available, so coverage is reported separately and missing sources do not become negative evidence. `KEY_MISSING`, errors, timeouts, and pending scans are excluded.

If there are no conclusive provider, brand or trained-model signals, the score is `null`, classification is `UNKNOWN`, and confidence is `INSUFFICIENT`. This avoids turning outages into a clean score.

## Bands

- 0–20 Low
- 21–40 Moderate
- 41–60 Elevated
- 61–80 High
- 81–100 Critical

## Confidence and limitations

Evidence confidence describes coverage (`SIGNAL_ONLY`, `LIMITED`, `PARTIAL`, `MULTI_SOURCE`) and is not a statistical confidence interval. Scores are screening heuristics, not calibrated probabilities. Providers may share upstream intelligence and can be correlated; current source weights are a documented starting point, not a statistically estimated combination. Historical evidence timestamps are preserved per provider. The current engine does not decay old observations by freshness, and domain age/DNS/TLS anomalies are not score inputs yet. New domains are not automatically scored malicious.
