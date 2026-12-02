"""Run from the repository root. Input/output reside in ignored backend/data only."""
import asyncio
import csv
import gzip
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.update(DATABASE_URL="sqlite://", CORS_ORIGINS="[]", ENVIRONMENT="development")

from app.database import Base, SessionLocal, engine
from app.models import audit, report_flag  # register all tables for the isolated database
from app.services.threat_intel.aggregator import aggregator

CONTROLS = """www.nasa.gov www.nist.gov www.noaa.gov www.nih.gov www.cdc.gov www.loc.gov
www.si.edu www.usgs.gov www.nsf.gov www.energy.gov www.esa.int www.who.int www.un.org
www.unesco.org www.iana.org www.icann.org www.w3.org www.rfc-editor.org www.python.org
www.rust-lang.org go.dev www.debian.org www.kernel.org www.postgresql.org sqlite.org
www.mozilla.org www.wikipedia.org www.mit.edu www.ox.ac.uk www.cam.ac.uk""".split()


def cases(now):
    seen = set()
    with gzip.open(ROOT / "data/validation-feed.gz", "rt", encoding="utf-8-sig") as stream:
        for row in csv.DictReader(stream):
            url = row["url"]
            host = urlsplit(url).hostname
            age = now - datetime.fromisoformat(row["verification_time"])
            if (row["verified"] != "yes" or row["online"] != "yes" or host in seen
                    or not timedelta(0) <= age <= timedelta(days=3)
                    or not host or len(url) > 512 or urlsplit(url).query or urlsplit(url).username):
                continue
            seen.add(host)
            yield url, "phishing", row["phish_id"], row["verification_time"]
            if len(seen) == 30:
                break
    for host in CONTROLS:
        yield "https://" + host + "/", "legitimate", host, None
    yield "https://unavailable.invalid/", "inconclusive", "IANA reserved", None


async def main():
    Base.metadata.create_all(engine)
    now = datetime.now(timezone.utc)
    rows = list(cases(now))
    positives = [row for row in rows if row[1] == "phishing"]
    controls = [row for row in rows if row[1] == "legitimate"]
    # Alternate classes to distribute quota outages and time-dependent effects.
    ordered = [row for pair in zip(positives, controls) for row in pair]
    ordered += controls[len(positives):] + [rows[-1]]
    output = ROOT / "data/validation-observations.jsonl"
    with output.open("x", encoding="utf8") as stream, SessionLocal() as db:
        for index, (url, label, source_id, verified) in enumerate(ordered):
            scan = await aggregator.analyze_indicator(db, url, reuse_cache=False)
            record = dict(indicator=url.replace("http", "hxxp", 1).replace(".", "[.]"),
                          truth=label, source_id=source_id, verified=verified,
                          checked=scan.created_at.isoformat(), split="holdout" if index % 4 < 2 else "development",
                          providers=[p.model_dump(mode="json") for p in scan.providers],
                          ml=scan.ml_prediction, features=scan.url_features, brands=scan.brand_findings)
            stream.write(json.dumps(record) + "\n")
            stream.flush()
            if index + 1 < len(ordered):
                await asyncio.sleep(15)


if __name__ == "__main__":
    asyncio.run(main())

