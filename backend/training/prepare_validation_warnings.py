"""Download and stage qualifying findings using CyberWatch's authenticated APIs."""
import json
import os
import time
from datetime import datetime, timedelta, timezone

import httpx

from collect_validation import ROOT
from validate_deployment import API, post_with_rate_limit
from app.services.risk_scoring import vt_recent
from app.schemas.analysis import ProviderResultSchema


def main():
    directory = ROOT / "data"
    now = datetime.now(timezone.utc)
    rows = map(json.loads, (directory / "validation-live.jsonl").read_text(encoding="utf8").splitlines())
    ledger = directory / "validation-warnings.jsonl"
    recorded = {json.loads(line)["source_id"] for line in ledger.read_text(encoding="utf8").splitlines()} if ledger.exists() else set()
    headers = {"Authorization": "Bearer " + os.environ["CYBERWATCH_VALIDATION_TOKEN"]}
    with httpx.Client(base_url=API, headers=headers, timeout=35) as client, ledger.open("a", encoding="utf8") as output:
        client.get("/auth/me").raise_for_status()
        prior = {report["title"]: report for report in client.get("/users/me/reports").raise_for_status().json()}
        for row in rows:
            if row["truth"] != "phishing" or row["source_id"] in recorded:
                continue
            source = row["source_id"]
            outcome = {"source_id": source, "score": row["risk"]["score"]}
            engines = next(ProviderResultSchema.model_validate(item) for item in row["providers"]
                           if item["provider_name"] == "VirusTotal v3")
            verified = datetime.fromisoformat(row["verified"])
            if row["risk"]["classification"] != "HIGH" or engines.malicious_count < 3 or not vt_recent(engines):
                outcome["status"] = "SKIPPED: no corroborating current direct high-risk finding"
            elif not timedelta(0) <= now - verified <= timedelta(days=3):
                outcome["status"] = "SKIPPED: verification older than 72 hours"
            else:
                endpoint = f"/analysis/{row['assessment']}/report.pdf"
                pdf = client.get(endpoint).raise_for_status()
                assert pdf.content.startswith(b"%PDF-1.4")
                path = directory / f"assessment-{row['assessment']}.pdf"
                path.write_bytes(pdf.content)
                assert httpx.get(API + endpoint, timeout=20).status_code == 401
                title = f"Verified phishing alert (PhishTank #{source})"
                outcome["pdf"] = path.name
                if title in prior:
                    outcome.update(status=prior[title]["moderation_status"], report_id=prior[title]["id"])
                else:
                    indicator = row["indicator"].replace("[.]", ".").replace("hxxp", "http", 1)
                    description = (
                        f"PhishTank entry {source} was marked verified and online at collection. "
                        f"Verification timestamp {row['verified']}. CyberWatch scored this URL {row['risk']['score']}/100 "
                        f"(HIGH) at {row['checked']}. VirusTotal returned {engines.malicious_count} malicious "
                        f"and {engines.suspicious_count} suspicious engine votes. "
                        f"Review the attached assessment for all provider results and limitations. "
                        f"Indicator {row['indicator']}. Avoid this link and verify the destination independently."
                    )
                    result = post_with_rate_limit(client, "/reports", {
                        "indicator": indicator, "title": title, "description": description,
                        "threat_category": "PHISHING", "scan_assessment_id": row["assessment"],
                        "run_live_analysis": False,
                    })
                    if result.status_code == 409:
                        outcome["status"] = "SKIPPED: duplicate report or reused assessment"
                    else:
                        report_id = result.raise_for_status().json()["id"]
                        report = client.get(f"/reports/{report_id}").raise_for_status().json()
                        assert report["risk_assessment"]["score"] == row["risk"]["score"]
                        assert report["moderation_status"] == "PENDING"
                        outcome.update(status="PENDING", report_id=report_id)
                    time.sleep(13)
            output.write(json.dumps(outcome) + "\n")
            output.flush()


if __name__ == "__main__":
    main()
