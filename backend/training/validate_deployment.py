"""Scan a fixed PhishTank sample through the owned CyberWatch deployment, preserving snapshots."""
import json
import os
import time
from datetime import datetime, timezone

import httpx

from collect_validation import ROOT, cases
from app.services.security import normalize_and_validate_indicator

API = "https://cyberwatch-xi.vercel.app/api/v1"


def post_with_rate_limit(client, endpoint, payload):
    response = client.post(endpoint, json=payload)
    if response.status_code != 429:
        return response
    retry_after = response.headers.get("Retry-After", "")
    time.sleep(max(65, int(retry_after)) if retry_after.isdigit() else 65)
    return client.post(endpoint, json=payload)


def main():
    directory = ROOT / "data"
    output = directory / "validation-live.jsonl"
    rows = list(cases(datetime.now(timezone.utc)))
    positives = [r for r in rows if r[1] == "phishing"]
    controls = [r for r in rows if r[1] == "legitimate"]
    ordered = [row for pair in zip(positives, controls) for row in pair] + controls[len(positives):] + [rows[-1]]
    done = set()
    if output.exists():
        done = {json.loads(line)["source_id"] for line in output.read_text(encoding="utf8").splitlines()}
    token = os.environ["CYBERWATCH_VALIDATION_TOKEN"]
    with httpx.Client(base_url=API, headers={"Authorization": "Bearer " + token}, timeout=50) as client:
        client.get("/auth/me").raise_for_status()
        with output.open("a", encoding="utf8") as stream:
            for index, (url, truth, source_id, verified) in enumerate(ordered):
                if source_id in done:
                    continue
                normalize_and_validate_indicator(url)
                response = post_with_rate_limit(client, "/analysis/url", {"indicator": url, "consent_external_sharing": True})
                response.raise_for_status()
                scan = response.json()
                assert scan["risk_assessment"]["algorithm_version"] == "cyberwatch-evidence-v2"
                record = dict(indicator=url.replace("http", "hxxp", 1).replace(".", "[.]"), truth=truth,
                              source_id=source_id, verified=verified, checked=scan["created_at"],
                              split="holdout" if index % 4 < 2 else "development",
                              providers=scan["providers"], ml=scan["ml_prediction"], features=scan["url_features"],
                              brands=scan["brand_findings"], risk=scan["risk_assessment"], assessment=scan["scan_assessment_id"])
                stream.write(json.dumps(record) + "\n")
                stream.flush()
                if index + 1 < len(ordered):
                    time.sleep(15)


if __name__ == "__main__":
    main()
