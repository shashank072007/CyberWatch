import logging
from typing import Optional

import httpx

from app.config import settings
from app.models.analysis import ProviderStatus, ThreatClassification
from app.schemas.analysis import ProviderResultSchema
from app.services.threat_intel.base import BaseThreatProvider

logger = logging.getLogger(__name__)


class URLhausProvider(BaseThreatProvider):
    def __init__(self, api_key: Optional[str] = None, transport: Optional[httpx.AsyncBaseTransport] = None):
        super().__init__("URLhaus", transport=transport)
        self.api_key = settings.URLHAUS_API_KEY if api_key is None else api_key
        self.endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
        self.host_endpoint = "https://urlhaus-api.abuse.ch/v1/host/"

    async def analyze(self, indicator: str, hostname: str) -> ProviderResultSchema:
        if not self.api_key:
            return self._failure(ProviderStatus.KEY_MISSING, "URLHAUS_API_KEY is not configured.")
        timeout = httpx.Timeout(6.0, connect=3.0)
        limits = httpx.Limits(max_connections=5, max_keepalive_connections=2)
        headers = {"Accept": "application/json", "Auth-Key": self.api_key}

        try:
            async with httpx.AsyncClient(timeout=timeout, limits=limits, follow_redirects=False, transport=self.transport) as client:
                status_code, data = await self.request_json(client, "POST", self.endpoint, data={"url": indicator}, headers=headers)
                if status_code != 200:
                    return self._http_failure(status_code)
                if not isinstance(data, dict):
                    raise ValueError("URLhaus response was not an object.")

                if data.get("query_status") == "ok":
                    threat = data.get("threat") if isinstance(data.get("threat"), str) else "Malware distribution"
                    return ProviderResultSchema(
                        provider_name="URLhaus (abuse.ch)", status=ProviderStatus.SUCCESS,
                        overall_classification=ThreatClassification.POTENTIALLY_MALICIOUS,
                        malicious_count=1, threat_score=95.0,
                        threat_details={"urlhaus_reference": data.get("urlhaus_reference"), "threat": threat,
                                        "url_status": data.get("url_status"), "tags": data.get("tags") or [],
                                        "reporter": data.get("reporter"), "date_added": data.get("date_added")},
                        response_status=status_code,
                        message=f"URL is listed in URLhaus. Threat type: {threat}.")

                if data.get("query_status") != "no_results":
                    return self._failure(ProviderStatus.ERROR, "URLhaus returned an unrecognized query status.")

                host_status, host_data = await self.request_json(client, "POST", self.host_endpoint, data={"host": hostname}, headers=headers)
                if host_status != 200:
                    return self._http_failure(host_status)
                if not isinstance(host_data, dict):
                    raise ValueError("URLhaus host response was not an object.")
                if host_data.get("query_status") == "ok":
                    urls = host_data.get("urls") or []
                    if not isinstance(urls, list):
                        raise ValueError("URLhaus host entries were malformed.")
                    count = len(urls)
                    return ProviderResultSchema(
                        provider_name="URLhaus (abuse.ch)", status=ProviderStatus.SUCCESS,
                        overall_classification=ThreatClassification.SUSPICIOUS, suspicious_count=1,
                        threat_score=45.0,
                        threat_details={"host": hostname, "associated_malware_urls": count,
                                        "firstseen": host_data.get("firstseen")},
                        response_status=host_status,
                        message=f"URL is not listed, but URLhaus reports {count} malware URL(s) for this host.")
                if host_data.get("query_status") == "no_results":
                    return ProviderResultSchema(
                        provider_name="URLhaus (abuse.ch)", status=ProviderStatus.SUCCESS,
                        overall_classification=ThreatClassification.NO_THREAT_DETECTED,
                        threat_details={"query_status": "no_results"},
                        response_status=host_status,
                        message="No matching URLhaus entry was found. This does not establish that the indicator is safe.")
                return self._failure(ProviderStatus.ERROR, "URLhaus returned an unrecognized host query status.")
        except httpx.TimeoutException:
            return self._failure(ProviderStatus.OFFLINE, "URLhaus request timed out.")
        except httpx.TransportError:
            return self._failure(ProviderStatus.OFFLINE, "URLhaus could not be reached.")
        except Exception as exc:
            logger.warning("URLhaus request or response parsing failed: %s", type(exc).__name__)
            return self._failure(ProviderStatus.ERROR, "URLhaus returned an invalid response or could not be reached.")

    def _http_failure(self, status_code: int) -> ProviderResultSchema:
        if status_code in (401, 403):
            return self._failure(ProviderStatus.AUTH_FAILED, "URLhaus rejected the configured API key.", status_code)
        if status_code == 429:
            return self._failure(ProviderStatus.RATE_LIMITED, "URLhaus rate limit reached.", status_code)
        if status_code >= 500:
            return self._failure(ProviderStatus.OFFLINE, f"URLhaus is unavailable (HTTP {status_code}).", status_code)
        return self._failure(ProviderStatus.ERROR, f"URLhaus returned HTTP {status_code}.", status_code)

    @staticmethod
    def _failure(provider_status: ProviderStatus, message: str, response_status: Optional[int] = None) -> ProviderResultSchema:
        return ProviderResultSchema(
            provider_name="URLhaus (abuse.ch)", status=provider_status,
            overall_classification=ThreatClassification.INCONCLUSIVE,
            threat_details={"reason": message}, message=f"{message} No threat assessment was produced.",
            response_status=response_status, failure_reason=message)
