import base64
import logging
from ipaddress import ip_address
from typing import Any, Optional

import httpx

from app.config import settings
from app.models.analysis import ProviderStatus, ThreatClassification
from app.schemas.analysis import ProviderResultSchema
from app.services.threat_intel.base import BaseThreatProvider

logger = logging.getLogger(__name__)


class VirusTotalProvider(BaseThreatProvider):
    def __init__(self, api_key: Optional[str] = None, transport: Optional[httpx.AsyncBaseTransport] = None):
        super().__init__("VirusTotal", transport=transport)
        self.api_key = settings.VIRUSTOTAL_API_KEY if api_key is None else api_key
        self.base_url = "https://www.virustotal.com/api/v3"

    async def analyze(self, indicator: str, hostname: str) -> ProviderResultSchema:
        if not self.api_key:
            return self._failure(ProviderStatus.KEY_MISSING, "VIRUSTOTAL_API_KEY is not configured.")

        url_id = base64.urlsafe_b64encode(indicator.encode("utf-8")).decode("ascii").rstrip("=")
        headers = {"x-apikey": self.api_key, "Accept": "application/json"}
        timeout = httpx.Timeout(8.0, connect=3.0)
        limits = httpx.Limits(max_connections=5, max_keepalive_connections=2)

        try:
            async with httpx.AsyncClient(timeout=timeout, limits=limits, follow_redirects=False, transport=self.transport) as client:
                status_code, data = await self.request_json(client, "GET", f"{self.base_url}/urls/{url_id}", headers=headers)
                if status_code == 200:
                    return self._parse_report(data, scope="URL")

                if status_code == 404:
                    # Context uses the exact hostname, preserving shared-host boundaries.
                    try:
                        ip_address(hostname)
                    except ValueError:
                        domain_status, domain_data = await self.request_json(
                            client, "GET", f"{self.base_url}/domains/{hostname}", headers=headers
                        )
                        if domain_status == 200:
                            return self._parse_report(domain_data, scope="HOSTNAME")
                        if domain_status != 404:
                            error = self._http_failure(domain_status)
                            return error.model_copy(update={
                                "message": f"No exact URL report. Hostname lookup: {error.message}",
                                "threat_details": {"scope": "HOSTNAME", "exact_url_status": 404},
                            })
                    return ProviderResultSchema(
                        provider_name="VirusTotal v3", status=ProviderStatus.SUCCESS,
                        overall_classification=ThreatClassification.INCONCLUSIVE,
                        response_status=404, message="VirusTotal has no report for the URL or a hostname fallback.",
                    )

                return self._http_failure(status_code)
        except httpx.TimeoutException:
            return self._failure(ProviderStatus.OFFLINE, "VirusTotal request timed out.")
        except httpx.TransportError:
            return self._failure(ProviderStatus.OFFLINE, "VirusTotal could not be reached.")
        except Exception as exc:
            logger.warning("VirusTotal request or response parsing failed: %s", type(exc).__name__)
            return self._failure(ProviderStatus.ERROR, "VirusTotal returned an invalid response or could not be reached.")

    def _parse_report(self, data: Any, *, scope: str) -> ProviderResultSchema:
        attributes = data["data"]["attributes"]
        stats = attributes.get("last_analysis_stats", {})
        if not isinstance(stats, dict):
            raise ValueError("VirusTotal returned an invalid statistics object.")
        malicious = self._count(stats, "malicious")
        suspicious = self._count(stats, "suspicious")
        harmless = self._count(stats, "harmless")
        undetected = self._count(stats, "undetected")
        total = malicious + suspicious + harmless + undetected

        if scope == "URL" and malicious >= 3:
            classification = ThreatClassification.POTENTIALLY_MALICIOUS
        elif malicious or suspicious:
            classification = ThreatClassification.SUSPICIOUS
        elif scope == "URL" and (harmless or undetected):
            classification = ThreatClassification.NO_THREAT_DETECTED
        else:
            classification = ThreatClassification.INCONCLUSIVE

        message = f"{malicious} malicious and {suspicious} suspicious engine votes."
        if scope == "HOSTNAME":
            message = f"No exact URL report. Hostname-only findings: {message}"
        elif not total:
            message = "The URL report contains no verdicts from engines."
        elif not (malicious or suspicious):
            message = "VirusTotal returned zero malicious and zero suspicious engine votes. This does not prove safety."
        return ProviderResultSchema(
            provider_name="VirusTotal v3", status=ProviderStatus.SUCCESS,
            overall_classification=classification, malicious_count=malicious,
            suspicious_count=suspicious, harmless_count=harmless, undetected_count=undetected,
            threat_score=round((malicious + suspicious * 0.5) / max(total, 1) * 100, 1),
            threat_details={
                "scope": scope,
                "reputation": attributes.get("reputation", 0),
                "categories": attributes.get("categories", {}),
                "tags": attributes.get("tags", []),
                "last_analysis_date": attributes.get("last_analysis_date"),
            },
            response_status=200, message=message,
        )

    @staticmethod
    def _count(stats: dict[str, Any], field: str) -> int:
        value = stats.get(field, 0)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("VirusTotal returned an invalid detection count.")
        return value

    def _http_failure(self, status_code: int) -> ProviderResultSchema:
        if status_code in (401, 403):
            return self._failure(ProviderStatus.AUTH_FAILED, "VirusTotal rejected the configured API key.", status_code)
        if status_code == 429:
            return self._failure(ProviderStatus.RATE_LIMITED, "VirusTotal rate limit reached.", status_code)
        if status_code >= 500:
            return self._failure(ProviderStatus.OFFLINE, f"VirusTotal is unavailable (HTTP {status_code}).", status_code)
        return self._failure(ProviderStatus.ERROR, f"VirusTotal returned HTTP {status_code}.", status_code)

    @staticmethod
    def _failure(provider_status: ProviderStatus, message: str, response_status: Optional[int] = None) -> ProviderResultSchema:
        return ProviderResultSchema(
            provider_name="VirusTotal v3", status=provider_status,
            overall_classification=ThreatClassification.INCONCLUSIVE,
            threat_details={"reason": message}, message=f"{message} No threat assessment was produced.",
            response_status=response_status, failure_reason=message,
        )
