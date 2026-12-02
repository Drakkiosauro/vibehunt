"""Discovery package: crawling, optional browser rendering, fingerprinting, and source maps."""

from .browser import crawl_with_browser
from .crawler import crawl_target
from .fingerprint import fingerprint_stack
from .sourcemaps import analyze_sourcemaps

__all__ = ["crawl_target", "crawl_with_browser", "fingerprint_stack", "analyze_sourcemaps"]
