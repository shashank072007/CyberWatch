"""AbuseIPDB checks are IP reputation evidence, never direct domain verdicts."""
import asyncio
import ipaddress
import logging
import socket
from typing import Optional

import httpx

from app.config import settings
from app.models.analysis import ProviderStatus, ThreatClassification
from app.schemas.analysis import ProviderResultSchema
from app.services.threat_intel.base import BaseThreatProvider

logger = logging.getLogger(__name__)


class AbuseIPDBProvider(BaseThreatProvider):
    ENDPOINT = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self, api_key: Optional[str] = None, transport: Optional[httpx.AsyncBaseTransport] = None):
        super().__init__("AbuseIPDB", transport=transport)
        self.api_key = settings.ABUSEIPDB_API_KEY if api_key is None else api_key

    @staticmethod
    async def _public_ip(hostname: str) -> str:
        """Resolve an IP/hostname once, reject any non-public answer, then query one stable address."""
        try:
            address = ipaddress.ip_address(hostname)
            candidates = [address]
        except ValueError:
            answers = await asyncio.to_thread(socket.getaddrinfo, hostname, None, 0, socket.SOCK_STREAM)
            candidates = []
            for answer in answers:
                try:
                    candidates.append(ipaddress.ip_address(answer[4][0].split("%", 1)[0]))
                except ValueError:
                    continue
        unique = {str(address): address for address in candidates}
        if not unique or any(not address.is_global for address in unique.values()):
            raise ValueError("The domain did not resolve exclusively to public IP addresses.")
        ipv4 = sorted((address for address in unique.values() if address.version == 4), key=int)
        return str(ipv4[0] if ipv4 else sorted(unique.values(), key=int)[0])

    async def analyze(self, indicator: str, hostname: str) -> ProviderResultSchema:
        if not self.api_key:
            return self._failure(ProviderStatus.KEY_MISSING, "ABUSEIPDB_API_KEY is not configured.")
        try:
            ip = await self._public_ip(hostname)
        except (OSError, ValueError) as exc:
            return self._failure(ProviderStatus.ERROR, str(exc))

        timeout = httpx.Timeout(6.0, connect=3.0)
        limits = httpx.Limits(max_connections=3, max_keepalive_connections=1)
        try:
            async with httpx.AsyncClient(timeout=timeout, limits=limits, follow_redirects=False, transport=self.transport) as client:
                status_code, data = await self.request_json(
                    client, "GET", self.ENDPOINT,
                    params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""},
                    headers={"Accept": "application/json", "Key": self.api_key},
                )
            if status_code == 401 or status_code == 403:
                return self._failure(ProviderStatus.AUTH_FAILED, "AbuseIPDB rejected the configured credentials.", status_code)
            if status_code == 429:
                return self._failure(ProviderStatus.RATE_LIMITED, "AbuseIPDB rate limit reached.", status_code)
            if status_code >= 500:
                return self._failure(ProviderStatus.OFFLINE, "AbuseIPDB is temporarily unavailable.", status_code)
            if status_code != 200 or not isinstance(data, dict) or not isinstance(data.get("data"), dict):
                return self._failure(ProviderStatus.ERROR, "AbuseIPDB returned an invalid response.")
            record = data["data"]
            confidence = record.get("abuseConfidenceScore")
            reports = record.get("totalReports")
            if not isinstance(confidence, int) or not 0 <= confidence <= 100 or not isinstance(reports, int) or reports < 0:
                return self._failure(ProviderStatus.ERROR, "AbuseIPDB returned invalid reputation fields.")
            classification = (ThreatClassification.POTENTIALLY_MALICIOUS if confidence >= 75 and reports >= 3
                              else ThreatClassification.SUSPICIOUS if confidence >= 25 and reports >= 1
                              else ThreatClassification.NO_THREAT_DETECTED)
            return ProviderResultSchema(
                provider_name="AbuseIPDB (IP reputation)", status=ProviderStatus.SUCCESS,
                overall_classification=classification,
                malicious_count=1 if classification == ThreatClassification.POTENTIALLY_MALICIOUS else 0,
                suspicious_count=1 if classification == ThreatClassification.SUSPICIOUS else 0,
                threat_score=float(confidence),
                threat_details={
                    "queried_ip": ip, "abuse_confidence_score": confidence,
                    "total_reports": reports, "country_code": record.get("countryCode"),
                    "isp": record.get("isp"), "last_reported_at": record.get("lastReportedAt"),
                    "ip_reputation_only": True,
                },
                response_status=status_code,
                message=("IP reputation was checked; this is not proof that the complete domain is malicious."
                         if classification != ThreatClassification.NO_THREAT_DETECTED
                         else "No significant IP abuse reputation was reported; this does not establish safety."),
            )
        except (httpx.TimeoutException, httpx.NetworkError) as exc:
            logger.info("AbuseIPDB request unavailable: %s", type(exc).__name__)
            return self._failure(ProviderStatus.OFFLINE, "AbuseIPDB request timed out or could not connect.")
        except (ValueError, TypeError, KeyError):
            return self._failure(ProviderStatus.ERROR, "AbuseIPDB returned malformed or oversized JSON.")

    @staticmethod
    def _failure(status: ProviderStatus, reason: str, response_status: Optional[int] = None) -> ProviderResultSchema:
        return ProviderResultSchema(
            provider_name="AbuseIPDB (IP reputation)", status=status,
            overall_classification=ThreatClassification.INCONCLUSIVE,
            threat_details={"reason": reason}, message=reason,
            response_status=response_status, failure_reason=reason,
        )
