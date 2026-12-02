"""Route surface analyzers for URL fetchers, proxies, and file uploads."""

from .ssrf_upload import audit_fetch_and_upload_surfaces

__all__ = ["audit_fetch_and_upload_surfaces"]
