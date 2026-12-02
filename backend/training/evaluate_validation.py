"""Replay the same saved provider responses through v1 and v2."""
import json
import subprocess
from collections import Counter
from types import ModuleType

from collect_validation import ROOT
from app.models.analysis import ProviderStatus, ThreatClassification
from app.schemas.analysis import ProviderResultSchema

REPOSITORY = ROOT.parent
SCORING_PATH = "backend/app/services/risk_scoring.py"


def load_scorer(commit):
    ref = f"{commit}:{SCORING_PATH}"
    source = subprocess.check_output(["git", "show", ref], cwd=REPOSITORY, text=True)
    module = ModuleType(f"risk_scoring_{commit}")
    exec(compile(source, ref, "exec"), module.__dict__)
    return module.assess_risk


def evaluate(expected, predicted):
    tp = sum(a and b for a, b in zip(expected, predicted))
    fp = sum(not a and b for a, b in zip(expected, predicted))
    fn = sum(a and not b for a, b in zip(expected, predicted))
    tn = len(expected) - tp - fp - fn

    def ratio(a, b):
        return round(a / b, 4) if b else None

    return dict(tp=tp, fp=fp, fn=fn, tn=tn, precision=ratio(tp, tp + fp),
                recall=ratio(tp, tp + fn), f1=ratio(2 * tp, 2 * tp + fp + fn),
                fpr=ratio(fp, fp + tn), fnr=ratio(fn, fn + tp), accuracy=ratio(tp + tn, len(expected)))


def main():
    directory = ROOT / "data"
    baseline = load_scorer("f77ea88")
    v2 = load_scorer("e253791")
    rows = [json.loads(line) for line in (directory / "validation-live.jsonl").read_text(encoding="utf8").splitlines()]
    counts = Counter()
    for row in rows:
        providers = [ProviderResultSchema.model_validate(p) for p in row["providers"]]
        args = (providers, row["brands"], row["ml"])
        row["v1"] = baseline(*args)
        row["v2"] = v2(*args)
        assert row["risk"] == row["v2"], "Live and replayed v2 outputs must agree"
        for provider in providers:
            outcome = provider.status.value
            if provider.status == ProviderStatus.SUCCESS:
                outcome = provider.overall_classification.value
            counts[(provider.provider_name, outcome)] += 1

    summary = {
        "counts": dict(Counter(row["truth"] for row in rows)),
        "providers": {f"{name} / {status}": n for (name, status), n in counts.items()},
        "model_statuses": dict(Counter(row["ml"]["status"] for row in rows)),
    }
    for split in ("development", "holdout", "all"):
        labeled = [row for row in rows if row["truth"] != "inconclusive" and split in ("all", row["split"])]
        truth = [row["truth"] == "phishing" for row in labeled]
        ml = [row for row in labeled if row["ml"]["status"] == "PREDICTED"]
        provider_metrics = {}
        for index in range(3):
            usable = [row for row in labeled if row["providers"][index]["status"] == "SUCCESS"
                      and row["providers"][index]["overall_classification"] != "INCONCLUSIVE"]
            if usable:
                provider_metrics[usable[0]["providers"][index]["provider_name"]] = {
                    "conclusive": len(usable),
                    **evaluate([row["truth"] == "phishing" for row in usable],
                               [row["providers"][index]["overall_classification"] != "NO_THREAT_DETECTED"
                                for row in usable]),
                }
        summary[split] = {
            "labeled": len(labeled),
            "v1_high_alert": evaluate(truth, [row["v1"]["classification"] in ("HIGH", "CRITICAL") for row in labeled]),
            "v2_high_alert": evaluate(truth, [row["v2"]["classification"] == "HIGH" for row in labeled]),
            "v1_any_alert": evaluate(truth, [row["v1"]["classification"] not in ("UNKNOWN", "LOW") for row in labeled]),
            "v2_any_alert": evaluate(truth, [row["v2"]["classification"] not in ("UNKNOWN", "LOW") for row in labeled]),
            "ml_available_only": evaluate([row["truth"] == "phishing" for row in ml],
                                          [row["ml"]["classification"] == "PHISHING_LIKELY" for row in ml]),
            "provider_conclusive_only": provider_metrics,
            "bands": {f"{version} / {label} / {band}": count for (version, label, band), count in Counter(
                (version, row["truth"], row[version]["classification"]) for row in labeled for version in ("v1", "v2")
            ).items()},
        }
    (directory / "validation-results.json").write_text(json.dumps(rows, indent=2), encoding="utf8")
    (directory / "validation-metrics.json").write_text(json.dumps(summary, indent=2), encoding="utf8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
