"""Optional trained classifier inference. No heuristic fallback is presented as ML."""
from pathlib import Path
import json
from typing import Any

from app.services.url_features import extract_url_features

MODEL_VERSION = "uci-phishing-url-v1"
FEATURE_NAMES = (
    "having_ip_address", "url_length", "having_at_symbol", "prefix_suffix", "having_sub_domain",
)
MODEL_PATH = Path(__file__).resolve().parents[2] / "artifacts" / "phishing_rf_v1.json"


def predict_phishing(indicator: str, model_path: Path = MODEL_PATH) -> dict[str, Any]:
    if not model_path.exists():
        return {
            "status": "NOT_CONFIGURED", "model_version": None,
            "message": "No trained model artifact is installed; no ML prediction was generated.",
        }
    try:
        model = json.loads(model_path.read_text(encoding="utf-8"))
        features = extract_url_features(indicator)
        key = ",".join(str(features[f"uci_{name}"]) for name in FEATURE_NAMES)
        confidence = float(model[key])
    except (KeyError, OSError, ValueError, TypeError):
        return {
            "status": "UNAVAILABLE", "model_version": MODEL_VERSION,
            "message": "The trained model could not be loaded or evaluated; no prediction was generated.",
        }
    label = "PHISHING_LIKELY" if confidence >= 0.5 else "PHISHING_NOT_INDICATED"
    active = [name for name in FEATURE_NAMES if features[f"uci_{name}"] == -1]
    return {
        "status": "PREDICTED", "classification": label,
        "confidence": round(confidence, 4), "confidence_type": "calibrated model probability",
        "model_version": MODEL_VERSION, "input_features": active,
        "explanation": "Prediction uses URL-only lexical features from the model's documented dataset mapping.",
        "limitations": [
            "This is a screening prediction, not confirmed threat intelligence.",
            "Training data is historical and the model does not inspect page content, redirects, DNS, or certificates.",
        ],
    }
