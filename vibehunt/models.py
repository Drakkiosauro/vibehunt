"""Core data models shared across discovery, audit modules, and exporters."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    evidence: str
    remediation: str
    location: str
    cwe: Optional[str] = None
    cvss_score: float = 0.0
    cvss_vector: Optional[str] = None
    fix_prompt: Optional[str] = None


@dataclass
class StackProfile:
    builders: set[str] = field(default_factory=set)
    frameworks: set[str] = field(default_factory=set)
    baas_providers: set[str] = field(default_factory=set)
    hosting: set[str] = field(default_factory=set)
    signals: list[str] = field(default_factory=list)


@dataclass
class SourceArtifact:
    url: str
    content: str
    kind: str  # "html", "bundle", "sourcemap_source"
    original_path: Optional[str] = None


@dataclass
class FirebaseConfig:
    api_key: Optional[str] = None
    project_id: Optional[str] = None
    database_url: Optional[str] = None
    storage_bucket: Optional[str] = None
    auth_domain: Optional[str] = None
    source_url: Optional[str] = None


@dataclass
class ScanContext:
    target_url: str
    root_status: int = 0
    root_headers: dict[str, str] = field(default_factory=dict)
    root_cookies: list[str] = field(default_factory=list)
    root_html: str = ""
    stack: StackProfile = field(default_factory=StackProfile)
    discovered_pages: set[str] = field(default_factory=set)
    js_urls: list[str] = field(default_factory=list)
    sourcemap_urls: list[str] = field(default_factory=list)
    artifacts: list[SourceArtifact] = field(default_factory=list)

    supabase_url: Optional[str] = None
    supabase_anon_key: Optional[str] = None
    firebase_configs: list[FirebaseConfig] = field(default_factory=list)
    convex_urls: set[str] = field(default_factory=set)
    pocketbase_urls: set[str] = field(default_factory=set)
    appwrite_endpoints: set[str] = field(default_factory=set)

    api_routes: set[str] = field(default_factory=set)
    trpc_procedures: set[str] = field(default_factory=set)
    graphql_endpoints: set[str] = field(default_factory=set)
    server_action_ids: set[str] = field(default_factory=set)

    findings: list[Finding] = field(default_factory=list)
    module_errors: dict[str, str] = field(default_factory=dict)


@dataclass
class ScanReport:
    target_url: str
    started_at: str
    duration_seconds: float
    requests_made: int
    bundles_analyzed: int
    sourcemaps_analyzed: int
    stack: StackProfile
    risk_score: int
    risk_grade: str
    findings: list[Finding]
    module_errors: dict[str, str] = field(default_factory=dict)

    @staticmethod
    def now_iso() -> str:
        return datetime.now(timezone.utc).isoformat()
