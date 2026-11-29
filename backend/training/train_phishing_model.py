r"""Train and evaluate a calibrated URL-only model on the licensed UCI ARFF dataset.

Usage: python training/train_phishing_model.py data/Training\ Dataset.arff
The five selected features are computable from the submitted URL. Other historical
dataset features require content/host inspection and are intentionally excluded.
"""
import json
import sys
from pathlib import Path

from itertools import product
from hashlib import sha256
import numpy as np
from scipy.io import arff
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
FEATURES = ["having_ip_address", "url_length", "having_at_symbol", "prefix_suffix", "having_sub_domain"]
SEED = 2026


def train(dataset_file: Path) -> dict:
    raw, _ = arff.loadarff(dataset_file)
    import pandas as pd
    data = pd.DataFrame.from_records(raw).drop_duplicates()
    data.columns = data.columns.str.lower()
    target_name = "Result" if "Result" in data else "result"
    data = data[FEATURES + [target_name]].apply(pd.to_numeric, errors="coerce").dropna()
    # Different websites can have identical lexical signals and opposing labels.
    # Preserve these observations after removing duplicate full records above.
    # UCI label -1 is phishing; +1 is legitimate.
    x = data[FEATURES].astype(float).to_numpy()
    y = (data[target_name].to_numpy() == -1).astype(int)
    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=0.25, random_state=SEED, stratify=y,
    )
    candidates = {
        "logistic_regression": make_pipeline(StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=2000, random_state=SEED)),
        "random_forest": RandomForestClassifier(n_estimators=400, max_depth=8, min_samples_leaf=4,
                                                class_weight="balanced", random_state=SEED, n_jobs=-1),
    }
    comparisons = {}
    for name, model in candidates.items():
        model.fit(x_train, y_train)
        predicted = model.predict(x_test)
        probability = model.predict_proba(x_test)[:, 1]
        comparisons[name] = {
            "precision": precision_score(y_test, predicted, zero_division=0),
            "recall": recall_score(y_test, predicted, zero_division=0),
            "f1": f1_score(y_test, predicted, zero_division=0),
            "roc_auc": roc_auc_score(y_test, probability),
            "accuracy": accuracy_score(y_test, predicted),
        }
    selected = candidates["random_forest"]
    calibrated = CalibratedClassifierCV(estimator=selected, method="sigmoid", cv=5)
    calibrated.fit(x_train, y_train)
    predicted = calibrated.predict(x_test)
    probability = calibrated.predict_proba(x_test)[:, 1]
    artifact_dir = ROOT / "artifacts"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    vectors = list(product((-1, 1), (-1, 0, 1), (-1, 1), (-1, 1), (-1, 0, 1)))
    probabilities = calibrated.predict_proba(np.asarray(vectors))[:, 1]
    lookup = {",".join(map(str, vector)): float(prob) for vector, prob in zip(vectors, probabilities)}
    (artifact_dir / "phishing_rf_v1.json").write_text(json.dumps(lookup, indent=2), encoding="utf-8")
    metrics = {
        "model_version": "uci-phishing-url-v1", "dataset": "UCI Phishing Websites, dataset 327",
        "dataset_doi": "10.24432/C51W2X", "license": "CC BY 4.0",
        "random_seed": SEED, "split": "stratified 75/25 holdout; exact duplicate rows removed",
        "domain_aware_split": False, "dataset_sha256": sha256(dataset_file.read_bytes()).hexdigest(),
        "rows_after_cleaning": int(len(data)), "class_counts_phishing_legitimate": {
            "phishing": int(y.sum()), "legitimate": int(len(y) - y.sum()),
        },
        "features": FEATURES, "comparison": comparisons,
        "selected_model_test": {
            "precision": precision_score(y_test, predicted, zero_division=0),
            "recall": recall_score(y_test, predicted, zero_division=0),
            "f1": f1_score(y_test, predicted, zero_division=0),
            "roc_auc": roc_auc_score(y_test, probability),
            "accuracy": accuracy_score(y_test, predicted),
            "confusion_matrix_labels": ["legitimate", "phishing"],
            "confusion_matrix": confusion_matrix(y_test, predicted, labels=[0, 1]).tolist(),
            "classification_report": classification_report(y_test, predicted, output_dict=True, zero_division=0),
        },
        "limitations": [
            "The 2015-era dataset is historical; measured performance is not current threat coverage.",
            "The source has no raw domains for group splitting; random stratified holdout may overestimate generalization.",
            "Only five URL lexical features are used online; domain age, DNS, TLS and page content are not inspected.",
        ],
    }
    (artifact_dir / "phishing_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python training/train_phishing_model.py PATH_TO_UCI_ARFF")
    print(json.dumps(train(Path(sys.argv[1])), indent=2))
