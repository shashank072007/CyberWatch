"""Deterministic reports built only from stored CyberWatch evidence."""
import re
import json
import textwrap
from datetime import datetime, timezone
from typing import Any


def build_report_data(assessment: dict[str, Any], providers: list[dict[str, Any]]) -> dict[str, Any]:
    risk = assessment.get("risk_assessment") or {}
    ml = assessment.get("ml_prediction") or {"status": "NOT_CONFIGURED", "message": "No model prediction stored."}
    domain = assessment.get("domain_intelligence")
    brand_findings = assessment.get("brand_findings") or []
    findings = []
    for item in providers:
        findings.append({
            "provider": item.get("provider"), "status": item.get("provider_status"),
            "classification": item.get("overall_classification"),
            "malicious_count": item.get("malicious_count", 0),
            "suspicious_count": item.get("suspicious_count", 0),
            "score": item.get("threat_score", 0),
            "evidence": item.get("threat_details", {}),
            "observed_at": item.get("created_at"),
            "is_mock_provider": item.get("is_mock_provider", False),
        })
    limitations = list(risk.get("limitations") or [])
    if ml.get("status") != "PREDICTED":
        limitations.append("No trained phishing model prediction is available for this assessment.")
    if not domain:
        limitations.append("RDAP, extended DNS records, and TLS inspection were not run for this assessment.")
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan_overview": {
            "assessment_id": assessment.get("id"),
            "indicator": assessment.get("normalized_indicator"),
            "created_at": assessment.get("created_at"),
        },
        "risk": {
            "score": risk.get("score"), "classification": risk.get("classification", "UNKNOWN"),
            "algorithm_version": risk.get("algorithm_version"),
            "evidence_confidence": risk.get("evidence_confidence", "INSUFFICIENT"),
            "coverage": risk.get("coverage", {"available": 0, "expected": 0}),
            "contributing_evidence": risk.get("contributing_evidence", []),
            "negative_findings": risk.get("negative_findings", []),
        },
        "threat_intelligence": findings,
        "url_features": assessment.get("url_features") or {},
        "ml_analysis": ml,
        "domain_intelligence": domain or {"status": "NOT_PERFORMED"},
        "brand_impersonation": {"status": "MATCHES_FOUND" if brand_findings else "ANALYZED_NO_MATCH", "findings": brand_findings},
        "precautions": [
            "Do not enter credentials or payment information unless you independently verify the destination.",
            "Treat provider and model findings as decision support; validate high-impact decisions with a security analyst.",
        ],
        "evidence_timestamps": [item["observed_at"] for item in findings if item.get("observed_at")],
        "limitations": limitations,
        "report_method": "Deterministic template generated from stored scan evidence; no LLM-authored claims.",
    }


def _pdf_escape(value: str) -> str:
    safe = value.encode("cp1252", "replace").decode("cp1252")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)").replace("\r", " ").replace("\n", " ")


def render_pdf(report: dict[str, Any]) -> bytes:
    """Render a small self-contained PDF using built-in Type 1 Helvetica fonts."""
    overview = report.get("scan_overview", {})
    risk = report.get("risk", {})
    lines = [
        "CYBERWATCH SECURITY ASSESSMENT", "Evidence-based scan report",
        f"Indicator: {overview.get('indicator', 'Unknown')}",
        f"Assessment ID: {overview.get('assessment_id', 'Unknown')}",
        f"Created: {overview.get('created_at', 'Unknown')}",
        f"Generated: {report.get('generated_at')}", "",
        "RISK SUMMARY",
        f"Score: {risk.get('score') if risk.get('score') is not None else 'UNKNOWN'} / 100",
        f"Classification: {risk.get('classification', 'UNKNOWN')}",
        f"Confidence: {risk.get('evidence_confidence', 'INSUFFICIENT')}",
        f"Coverage: {risk['coverage'].get('available', 0)} of {risk['coverage'].get('expected', 3)} providers",
        f"Scoring algorithm: {risk.get('algorithm_version', 'Unavailable')}", "",
        "THREAT INTELLIGENCE",
    ]
    for item in report.get("threat_intelligence", []):
        evidence = json.dumps(item.get("evidence", {}), ensure_ascii=True, sort_keys=True)
        lines.append(f"{item['provider']} | {item['status']} | {item['classification']}")
        if item["is_mock_provider"]:
            lines.append("Simulated provider evidence.")
        if item["status"] == "SUCCESS" and item["classification"] != "INCONCLUSIVE":
            lines.append(f"Engine or listing counts: {item['malicious_count']} malicious, {item['suspicious_count']} suspicious.")
        else:
            lines.append("No conclusive provider assessment.")
        lines.append(f"Observed: {item['observed_at']}. Details: {evidence[:700]}")

    lines.extend(["", "WHY THIS CLASSIFICATION"])
    for item in risk.get("contributing_evidence", []):
        lines.append(f"{item['source']} | {item['explanation']}")
    if not risk.get("contributing_evidence"):
        lines.append("No contributing evidence recorded.")
    ml = report.get("ml_analysis", {})
    lines.extend(["", "PHISHING MODEL"])
    if ml.get("status") == "PREDICTED":
        lines.append(f"{ml['classification']} | Estimated phishing probability {ml['confidence']:.1%}")
        lines.append(f"Model: {ml.get('model_version')}. {ml.get('explanation', '')}")
    else:
        lines.append(ml.get("message") or "No model prediction available.")
    lines.extend(["", "URL FEATURES"])
    for key, value in report.get("url_features", {}).items():
        if not key.startswith("uci_"):
            lines.append(f"{key.replace('_', ' ').capitalize()}: {value}")
    lines.extend(["", "DOMAIN AND BRAND CHECKS"])
    lines.append(json.dumps(report["domain_intelligence"], ensure_ascii=True, sort_keys=True)[:1600])
    lines.append(json.dumps(report["brand_impersonation"], ensure_ascii=True)[:1000])
    lines.extend(["", "PRECAUTIONS", *report["precautions"], "", "LIMITATIONS", *report["limitations"]])
    lines = [part for line in lines for part in (textwrap.wrap(
        re.sub(r"https?://[^\s\"}]+", lambda match: match[0].replace("http", "hxxp", 1).replace(".", "[.]"), line),
        width=90) or [""])]
    pages = [lines[index:index + 54] for index in range(0, len(lines), 54)] or [[]]
    objects: list[bytes] = []
    page_ids = [4 + index * 2 for index in range(len(pages))]
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    kids = " ".join(f"{identifier} 0 R" for identifier in page_ids)
    objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode())
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    color = {"LOW": "0 .32 .12", "MODERATE": ".44 .28 0", "HIGH": ".65 .06 .1"}.get(
        risk.get("classification"), ".3 .3 .3")
    if risk.get("algorithm_version") == "cyberwatch-evidence-v1":
        color = ".3 .3 .3"
    for index, page_lines in enumerate(pages):
        page_id = page_ids[index]
        content_id = page_id + 1
        stream = ["BT", "/F1 9 Tf", "48 790 Td", "12 TL"]
        for line in page_lines:
            stream.append("/F1 12 Tf" if line.isupper() or line.startswith("Classification:") else "/F1 9 Tf")
            stream.append((color if line.startswith("Classification:") else "0 0 0") + " rg")
            stream.append(f"({_pdf_escape(str(line)[:500])}) Tj T*")
        stream.append("ET")
        body = "\n".join(stream).encode("cp1252", "replace")
        objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>".encode())
        objects.append(b"<< /Length " + str(len(body)).encode() + b" >>\nstream\n" + body + b"\nendstream")
    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for number, obj in enumerate(objects, start=1):
        offsets.append(len(output))
        output.extend(f"{number} 0 obj\n".encode() + obj + b"\nendobj\n")
    xref = len(output)
    output.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        output.extend(f"{offset:010} 00000 n \n".encode())
    output.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode())
    return bytes(output)
