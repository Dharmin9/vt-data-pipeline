"""
VirusTotal API Client
=====================

Async HTTP client for the VirusTotal v3 API. Supports fetching
reports for domains, IP addresses, and file hashes.

Each IOC type maps to a different VT API resource path:
    - domain  → /domains/{value}
    - ip      → /ip_addresses/{value}
    - file    → /files/{hash}

The generic ``fetch_ioc_report()`` method dispatches to the correct
resource path based on the IOC type constant.
"""

import httpx

from app.core.config import settings


# Maps our internal IOC type names to VirusTotal API resource path segments.
VT_RESOURCE_PATHS = {
    "domain": "domains",
    "ip": "ip_addresses",
    "file": "files",
}


class VirusTotalClient:
    """Async client for interacting with the VirusTotal v3 REST API."""

    def __init__(self) -> None:
        self.base_url = settings.vt_base_url
        self.api_key = settings.vt_api_key
        self.timeout = settings.vt_timeout

    def _get_resource_path(self, ioc_type: str) -> str:
        """Map internal IOC type to VirusTotal resource path segment."""
        return VT_RESOURCE_PATHS.get(ioc_type)

    async def _fetch(self, resource_path: str) -> tuple[dict, int]:
        """Send a GET request to the VT API and return the parsed JSON + status code.

        Args:
            resource_path: Relative path appended to the base URL
                (e.g. "domains/google.com").

        Returns:
            A tuple of (response_json, http_status_code).

        Raises:
            ValueError: If the response body cannot be parsed as JSON.
        """
        url = f"{self.base_url}/{resource_path}"
        headers = {"x-apikey": self.api_key}

        async with httpx.AsyncClient(timeout=self.timeout) as client:
            response = await client.get(url, headers=headers)

        try:
            payload = response.json()
        except Exception as exc:
            raise ValueError(f"VirusTotal JSON parse error: {exc}") from exc

        return payload, response.status_code

    async def fetch_domain_report(self, domain: str) -> tuple[dict, int]:
        """Fetch the VirusTotal report for a domain name."""
        return await self._fetch(f"domains/{domain}")

    async def fetch_ip_report(self, ip: str) -> tuple[dict, int]:
        """Fetch the VirusTotal report for an IP address."""
        return await self._fetch(f"ip_addresses/{ip}")

    async def fetch_file_report(self, file_hash: str) -> tuple[dict, int]:
        """Fetch the VirusTotal report for a file hash (MD5/SHA1/SHA256)."""
        return await self._fetch(f"files/{file_hash}")

    async def fetch_ioc_report(self, ioc_type: str, identifier: str) -> tuple[dict, int]:
        """Generic dispatcher — routes to the correct VT endpoint by IOC type.

        Args:
            ioc_type: One of "domain", "ip", or "file".
            identifier: The IOC value to look up.

        Returns:
            A tuple of (response_json, http_status_code).

        Raises:
            ValueError: If ``ioc_type`` is not a supported type.
        """
        resource_type = VT_RESOURCE_PATHS.get(ioc_type)
        if resource_type is None:
            raise ValueError(f"Unsupported IOC type: {ioc_type}")
        return await self._fetch(f"{resource_type}/{identifier}")
