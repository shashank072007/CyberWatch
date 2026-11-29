from abc import ABC, abstractmethod
import json
from typing import Any, Dict, Optional, Tuple

import httpx
from app.schemas.analysis import ProviderResultSchema

class BaseThreatProvider(ABC):
    MAX_RESPONSE_BYTES = 1_000_000

    def __init__(self, name: str, transport: Optional[httpx.AsyncBaseTransport] = None):
        self.name = name
        self.transport = transport

    async def request_json(self, client: httpx.AsyncClient, method: str, url: str, **kwargs) -> Tuple[int, Any]:
        """Read bounded provider responses and parse JSON without following redirects."""
        async with client.stream(method, url, **kwargs) as response:
            content_length = response.headers.get("content-length")
            if content_length is not None and int(content_length) > self.MAX_RESPONSE_BYTES:
                raise ValueError("Threat provider response exceeded the configured size limit.")
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body.extend(chunk)
                if len(body) > self.MAX_RESPONSE_BYTES:
                    raise ValueError("Threat provider response exceeded the configured size limit.")
            if not body:
                return response.status_code, None
            return response.status_code, json.loads(body)

    @abstractmethod
    async def analyze(self, indicator: str, hostname: str) -> ProviderResultSchema:
        """
        Analyze the given indicator and return a structured ProviderResultSchema.
        """
        pass
