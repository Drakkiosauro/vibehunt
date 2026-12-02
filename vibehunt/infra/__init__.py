"""HTTP security headers and passive configuration posture auditors."""

from .misconfigs import audit_security_headers

__all__ = ["audit_security_headers"]
