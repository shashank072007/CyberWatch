# Risk scoring methodology

New scans use `cyberwatch-evidence-v3`. Stored v1 and v2 assessments keep their original score, bands, evidence and version. No schema migration or backfill is required.

## Decision table

Rules apply to successful, conclusive responses. For each source take the strongest applicable observation. The largest source value becomes the score. Sources have no additive weights. Several engines can share intelligence, and a URL and its IP can have very different reputations. A second observation can support a conclusion without increasing the number.

| Evidence | Points |
| --- | --- |
| Direct URLhaus match marked online | 95 |
| Direct URLhaus match offline or activity unspecified | 55 |
| URLhaus host match only | 40 |
| VirusTotal malicious votes, 1 / 2 / 3–4 / 5+ | 38 / 55 / 75 / 90 |
| VirusTotal suspicious votes without malicious votes | 28 |
| VirusTotal hostname-only flags when an exact URL report is missing | Same vote scale, capped at 50 for a recent report or 35 for an outdated or undated report |
| VirusTotal analysis older than 30 days, missing date, or future date | Cap positive signal at 55. Ignore as support for green. |
| AbuseIPDB suspicious or potentially malicious IP | Half the IP abuse score, bounded to 25–45 |
| Match against an active verified brand | 40 |
| Installed ML model estimates phishing probability of at least 0.5 | 45 × probability, rounded to one decimal |
| Other conclusive observations | 0 signal points |
| Failure, unavailable model, missing key, lookup miss or inconclusive result | No usable signal |

With no positive signal, green requires a VirusTotal observation no older than 30 days with at least five affirmative harmless votes and a conclusive URLhaus check. Otherwise the system abstains. Undetected engine votes and hostname-only reports do not satisfy this condition. An exact URL lookup miss may trigger one read-only VirusTotal hostname lookup. A hostname lookup with no flags remains inconclusive for the submitted URL, and an upstream failure or rate limit is shown explicitly. URLhaus concentrates on malware and a no-match provides limited information about phishing.

## Interpretation

Green LOW covers 0–20. Amber MODERATE covers scores above 20 through 60. Red HIGH covers scores above 60 through 100. Grey UNKNOWN has a null score. Scores are ordinal decision rules. A score of 90 does not imply a 90% chance of harm.

Coverage counts conclusive reputation providers out of three. Confidence labels describe the breadth of available evidence. SIGNAL_ONLY denotes local signals, LIMITED one provider, PARTIAL two, and MULTI_SOURCE three. An abstention is INSUFFICIENT even when providers returned records. A MULTI_SOURCE label does not imply three positive or independent findings. Read the individual explanations and timestamps. The separate provider consensus fields on the scan API are retained for older clients.

## Why v1 changed

The previous version averaged VirusTotal (30%), URLhaus (25%), IP reputation (20%), ML (10%) and brand similarity (15%) across available sources. VirusTotal divided weighted detections by the count of all engines, including those with no verdict. A direct hit could therefore average down to LOW. Conversely, the ML model could receive the entire weight when other sources were missing. The v2 rules prevent those two failure modes.

The threshold choices are engineering decisions. The [evaluation report](VALIDATION.md) records the measured v1/v2 benchmark. The v3 hostname fallback was verified separately through regression and production smoke tests.
