"""Passive fingerprinting of AI builders, JS frameworks, BaaS providers, and hosts."""

from ..models import ScanContext

BUILDER_PATTERNS: list[tuple[str, tuple[str, ...]]] = [
    ("Lovable", ("lovable.dev", "lovable.app", "gptengineer", "data-lov-id", "lovable-tagger")),
    ("Bolt.new", ("bolt.new", "stackblitz", "webcontainer")),
    ("v0 by Vercel", ("v0.dev", "v0.app", "v0_generated")),
    ("Replit", ("replit.app", "replit.dev", "__replco", "replit-badge")),
    ("Base44", ("base44.app", "base44.com", "@base44/sdk")),
    ("Emergent", ("emergent.sh", "emergentagent")),
]

FRAMEWORK_PATTERNS: list[tuple[str, tuple[str, ...]]] = [
    ("Next.js", ("/_next/static/", "__next_f", "__NEXT_DATA__", "next-action")),
    ("Vite", ("/assets/index-", "vite/preload-helper", "@vite/client")),
    ("Astro", ("astro-island", "/_astro/")),
    ("Nuxt", ("/_nuxt/", "__NUXT__")),
    ("SvelteKit", ("/_app/immutable/", "__sveltekit")),
    ("Remix", ("__remixContext", "__remixManifest")),
]


def fingerprint_stack(ctx: ScanContext) -> None:
    """Populate ctx.stack from root HTML, headers, URL, and collected JS artifacts."""
    headers = ctx.root_headers
    corpus = "\n".join(
        [ctx.target_url, ctx.root_html[:25000]]
        + [a.url for a in ctx.artifacts]
        + [a.content[:4000] for a in ctx.artifacts if a.kind == "bundle"][:15]
    ).lower()

    for builder, markers in BUILDER_PATTERNS:
        for marker in markers:
            if marker in corpus:
                ctx.stack.builders.add(builder)
                ctx.stack.signals.append(f"builder:{builder} ({marker})")
                break

    for framework, markers in FRAMEWORK_PATTERNS:
        for marker in markers:
            if marker in corpus:
                ctx.stack.frameworks.add(framework)
                ctx.stack.signals.append(f"framework:{framework} ({marker})")
                break

    if "next.js" in headers.get("x-powered-by", "").lower() or "x-nextjs-cache" in headers:
        ctx.stack.frameworks.add("Next.js")
    if "x-vercel-id" in headers or "vercel" in headers.get("server", "").lower():
        ctx.stack.hosting.add("Vercel")
    if "x-nf-request-id" in headers or "netlify" in headers.get("server", "").lower():
        ctx.stack.hosting.add("Netlify")
    if "cf-ray" in headers or "cloudflare" in headers.get("server", "").lower():
        ctx.stack.hosting.add("Cloudflare")
    if "x-railway-request-id" in headers or ".up.railway.app" in ctx.target_url.lower():
        ctx.stack.hosting.add("Railway")
    if "x-render-origin-server" in headers or ".onrender.com" in ctx.target_url.lower():
        ctx.stack.hosting.add("Render")

    if ctx.supabase_url or "supabase" in corpus:
        ctx.stack.baas_providers.add("Supabase")
    if ctx.firebase_configs or "firebaseapp.com" in corpus or "firestore.googleapis.com" in corpus:
        ctx.stack.baas_providers.add("Firebase")
    if ctx.convex_urls or ".convex.cloud" in corpus:
        ctx.stack.baas_providers.add("Convex")
    if ctx.pocketbase_urls or "pocketbase" in corpus:
        ctx.stack.baas_providers.add("PocketBase")
    if ctx.appwrite_endpoints or "appwrite" in corpus:
        ctx.stack.baas_providers.add("Appwrite")
