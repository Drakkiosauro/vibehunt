"""Framework-specific auditors for Next.js, REST API routes, GraphQL, and tRPC."""

from .graphql_trpc import audit_graphql_trpc
from .nextjs import audit_nextjs_and_apis

__all__ = ["audit_nextjs_and_apis", "audit_graphql_trpc"]
