"""Bounded-concurrency async HTTP client used by all audit modules."""

import asyncio
from typing import Any, Optional

import httpx

DEFAULT_USER_AGENT = "VibeHunt/0.2 (Authorized Security Audit)"
MAX_BODY_BYTES = 5 * 1024 * 1024


class AuditClient:
    """Thin concurrency-limited wrapper over httpx.AsyncClient."""

    def __init__(
        self,
        timeout: float = 10.0,
        concurrency: int = 10,
        extra_headers: Optional[dict[str, str]] = None,
        verify_ssl: bool = True,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        headers = {"User-Agent": DEFAULT_USER_AGENT}
        if extra_headers:
            headers.update(extra_headers)
        self._client = httpx.AsyncClient(
            timeout=timeout,
            headers=headers,
            verify=verify_ssl,
            follow_redirects=False,
            transport=transport,
        )
        self._semaphore = asyncio.Semaphore(max(1, concurrency))
        self.requests_made = 0

    async def __aenter__(self) -> "AuditClient":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self._client.aclose()

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[dict[str, str]] = None,
        json_body: Any = None,
        content: Optional[bytes | str] = None,
        follow_redirects: bool = False,
        max_bytes: int = MAX_BODY_BYTES,
    ) -> Optional[httpx.Response]:
        """Send an HTTP request under the concurrency limit; returns None on network failure."""
        async with self._semaphore:
            self.requests_made += 1
            try:
                resp = await self._client.request(
                    method,
                    url,
                    headers=headers,
                    json=json_body,
                    content=content,
                    follow_redirects=follow_redirects,
                )
                if len(resp.content) > max_bytes:
                    return None
                return resp
            except httpx.HTTPError:
                return None

    async def get(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str]] = None,
        follow_redirects: bool = False,
    ) -> Optional[httpx.Response]:
        return await self.request("GET", url, headers=headers, follow_redirects=follow_redirects)

    async def post(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str]] = None,
        json_body: Any = None,
        content: Optional[bytes | str] = None,
        follow_redirects: bool = False,
    ) -> Optional[httpx.Response]:
        return await self.request(
            "POST",
            url,
            headers=headers,
            json_body=json_body,
            content=content,
            follow_redirects=follow_redirects,
        )

    async def options(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str]] = None,
    ) -> Optional[httpx.Response]:
        return await self.request("OPTIONS", url, headers=headers)
