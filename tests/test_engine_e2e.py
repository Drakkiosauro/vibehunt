"""End-to-end tests exercising the full VibeHunt engine against a mocked vibe-coded app."""

import base64
import json

import httpx

from vibehunt.engine import run_audit
from vibehunt.reporting import to_fix_prompt, to_html, to_json, to_markdown, to_sarif


def _jwt(role: str) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256"}').decode().rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps({"iss": "supabase", "role": role}).encode()).decode().rstrip("=")
    return f"{hdr}.{body}.sig1234567890abcdef"


async def test_full_audit_pipeline_detects_all_vibe_categories() -> None:
    anon_jwt = _jwt("anon")
    sb_url = "https://abcdefghijklmno1234.supabase.co"
    fb_db = "https://vibe-demo-default-rtdb.firebaseio.com"

    html_doc = """
    <!doctype html>
    <html>
      <head><meta name="generator" content="lovable.dev"></head>
      <body>
        <script src="/_next/static/chunks/app.js"></script>
        <script src="https://cdn.jsdelivr.net/npm/lodash@4.17.20/lodash.min.js"></script>
      </body>
    </html>
    """

    bundle_js = f"""
    const sbUrl = "{sb_url}";
    const sbKey = "{anon_jwt}";
    const firebaseConfig = {{
      apiKey: "AIzaSyA1234567890abcdefGHIJKLMNO1234567",
      projectId: "vibe-demo",
      databaseURL: "{fb_db}"
    }};
    localStorage.setItem("auth_token", "abc");
    const openai = new OpenAI({{ dangerouslyAllowBrowser: true }});
    const actionId = createServerReference("0123456789abcdef0123456789abcdef01234567");
    fetch("/api/checkout", {{ method: "POST", body: JSON.stringify({{ amount: 100, credits: 50 }}) }});
    fetch("/api/users/update", {{ method: "POST", body: JSON.stringify({{ isAdmin: true }}) }});
    fetch("/api/proxy");
    fetch("/api/upload");
    fetch("/api/chat");
    fetch("/api/webhooks/stripe");
    fetch("/api/trpc/user.list");
    fetch("/api/users");
    const nextUrl = searchParams.get("redirect");
    window.location.href = searchParams.get("redirect");
    //# sourceMappingURL=app.js.map
    """

    sourcemap_json = json.dumps(
        {
            "version": 3,
            "sources": ["src/app/admin.tsx"],
            "sourcesContent": [
                "// TODO: add auth check before launch\nif (user.email === 'owner@vibe.test') { showAdmin(); }"
            ],
            "mappings": "AAAA",
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)

        if url == "https://vibe.test":
            return httpx.Response(
                200,
                text=html_doc,
                headers={
                    "Content-Type": "text/html",
                    "X-Powered-By": "Next.js",
                    "Set-Cookie": "session_id=abc123; Path=/",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                },
            )
        if url == "https://vibe.test/_next/static/chunks/app.js":
            return httpx.Response(200, text=bundle_js, headers={"Content-Type": "application/javascript"})
        if url == "https://vibe.test/_next/static/chunks/app.js.map":
            return httpx.Response(200, text=sourcemap_json, headers={"Content-Type": "application/json"})

        if url == f"{sb_url}/rest/v1/":
            return httpx.Response(200, json={"paths": {"/": {}, "/profiles": {}, "/rpc/get_stats": {}}})
        if url.startswith(f"{sb_url}/rest/v1/profiles"):
            return httpx.Response(
                200,
                json=[{"id": 1, "email": "alice@test.local", "role": "user"}],
                headers={"Content-Range": "0-0/42"},
            )
        if url == f"{sb_url}/auth/v1/settings":
            return httpx.Response(200, json={"disable_signup": False, "mailer_autoconfirm": True})
        if url == f"{sb_url}/storage/v1/bucket":
            return httpx.Response(200, json=[{"name": "avatars", "public": True}])

        if url == f"{fb_db}/.json?shallow=true":
            return httpx.Response(200, json={"users": True, "chats": True})

        if url == "https://vibe.test/api/users":
            return httpx.Response(200, json=[{"id": 1, "email": "admin@vibe.test", "role": "admin"}])
        if url == "https://vibe.test/api/trpc/user.list":
            return httpx.Response(200, json={"result": {"data": ["u1"]}})

        if url == "https://vibe.test/graphql" and request.method == "POST":
            body = json.loads(request.content.decode())
            if isinstance(body, list):
                return httpx.Response(200, json=[{"data": {"__typename": "Query"}}, {"data": {"__typename": "Query"}}])
            if "__schema" in body.get("query", ""):
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "__schema": {
                                "queryType": {"name": "Query"},
                                "mutationType": {"name": "Mutation"},
                                "types": [{"name": "User", "kind": "OBJECT"}],
                            }
                        }
                    },
                )
            return httpx.Response(200, json={"data": {"__typename": "Query"}})

        if url == "https://vibe.test/graphiql":
            return httpx.Response(200, text="<html><title>GraphiQL</title></html>")

        if url == "https://api.osv.dev/v1/querybatch":
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-35jh-r3h4-6jhm"}]}]})

        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)
    report = await run_audit("https://vibe.test", transport=transport)

    rule_ids = {f.rule_id for f in report.findings}
    assert "Lovable" in report.stack.builders
    assert "Next.js" in report.stack.frameworks
    assert "Supabase" in report.stack.baas_providers
    assert "Firebase" in report.stack.baas_providers

    for expected in (
        "VH-MAP-001",
        "VH-MAP-002",
        "VH-SUP-001",
        "VH-SUP-003",
        "VH-SUPA-001",
        "VH-SUPA-002",
        "VH-SUPA-003",
        "VH-SUPA-004",
        "VH-FB-001",
        "VH-API-001",
        "VH-API-003",
        "VH-NEXT-001",
        "VH-GQL-001",
        "VH-GQL-002",
        "VH-GQL-003",
        "VH-TRPC-001",
        "VH-AUTH-001",
        "VH-AUTH-002",
        "VH-AUTH-003",
        "VH-AUTH-004",
        "VH-PAY-001",
        "VH-PAY-002",
        "VH-SURF-001",
        "VH-SURF-002",
        "VH-AI-001",
        "VH-AI-003",
        "VH-HDR-001",
        "VH-HDR-003",
        "VH-CORS-001",
    ):
        assert expected in rule_ids, f"Missing expected finding {expected}"

    assert report.risk_grade == "F"
    assert json.loads(to_json(report))["tool"] == "vibehunt"
    sarif = json.loads(to_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)
    assert "# VibeHunt Audit Report" in to_markdown(report)
    assert "<!doctype html>" in to_html(report)
    assert "priority order" in to_fix_prompt(report)
