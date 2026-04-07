"""
VirusTotal API Client (Collector)
==================================

Synchronous HTTP client for the VirusTotal v3 API, used exclusively
by the Background Collector service. The collector uses sync calls
because APScheduler jobs run in a thread pool.

Each IOC type maps to a different VT API resource path:
    - domain → /domains/{value}
    - ip     → /ip_addresses/{value}
    - file   → /files/{hash}
"""

import logging

import httpx

from collector.config import collector_settings

logger = logging.getLogger(__name__)

# Maps internal IOC type names to VirusTotal API resource path segments.
VT_RESOURCE_PATHS = {
    "domain": "domains",
    "ip": "ip_addresses",
    "file": "files",
}


class VirusTotalClient:
    """Synchronous client for the VirusTotal v3 REST API.

    Used by collector tasks to fetch IOC reports.
    """

    def __init__(self) -> None:
        self.base_url = collector_settings.vt_base_url
        self.api_key = collector_settings.vt_api_key
        self.timeout = collector_settings.vt_timeout

    def _get_resource_path(self, ioc_type: str) -> str | None:
        """Map internal IOC type to VirusTotal resource path segment."""
        return VT_RESOURCE_PATHS.get(ioc_type)

    def fetch_ioc_report(self, ioc_type: str, identifier: str) -> tuple[dict, int]:
        """Fetch an IOC report from VirusTotal (synchronous).

        Args:
            ioc_type: One of "domain", "ip", or "file".
            identifier: The IOC value to look up.

        Returns:
            A tuple of (response_json, http_status_code).
        """
        resource_type = VT_RESOURCE_PATHS.get(ioc_type)
        if resource_type is None:
            raise ValueError(f"Unsupported IOC type: {ioc_type}")

        url = f"{self.base_url}/{resource_type}/{identifier}"
        headers = {"x-apikey": self.api_key}

        try:
            with httpx.Client(timeout=self.timeout) as client:
                response = client.get(url, headers=headers)
            payload = response.json()
            return payload, response.status_code
        except httpx.RequestError as exc:
            logger.error("VT request failed for %s/%s: %s", ioc_type, identifier, exc)
            return {"error": str(exc)}, 0
        except Exception as exc:
            logger.error("VT parse error for %s/%s: %s", ioc_type, identifier, exc)
            return {"error": str(exc)}, 0
