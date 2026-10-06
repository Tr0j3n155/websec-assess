"""
Security Knowledge Base core.

A scenario-driven, source-preserving knowledge base for the authorized
assessment agents. Supports:

- kb-import  <url-or-local-dir>   import and normalize security material
- kb-search  <query>              retrieve relevant knowledge items
- kb-scenarios <query>            retrieve reusable security scenarios
- kb-route   --agent <name>       curated retrieval for a specific employee
- kb-item    <id>                 full metadata for one item
- kb-refresh                       rebuild the search index
- kb-seed                          (re)create the builtin system references
- kb-remove  <source-slug>        delete one imported source's contribution
- kb-stats / kb-list               inventory

Everything resolves from the repository root (ROOT), not the current working
directory, so agent calls work from any cwd.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KB_ROOT = ROOT / "knowledge"
LIB_DIR = KB_ROOT / "library"
ITEMS_DIR = KB_ROOT / "items"
SCENARIOS_DIR = KB_ROOT / "scenarios"
REPOS_DIR = KB_ROOT / "repos"
INDEX_PATH = KB_ROOT / "index.json"
SOURCES_PATH = KB_ROOT / "sources.json"

MAX_ITEM_BYTES = 1_500_000
MAX_SCENARIOS_PER_ITEM = 8
DEFAULT_LIMIT = 8

CONTENT_TYPES = [
    "checklist",
    "methodology",
    "vulnerability_class",
    "attack_scenario",
    "poc",
    "report",
    "case_study",
    "false_positive",
    "remediation",
    "reference",
]

SKIP_DIRS = {
    ".git",
    ".svn",
    ".hg",
    "node_modules",
    "dist",
    "build",
    "target",
    "__pycache__",
    ".cache",
    ".gradle",
    "vendor",
    ".next",
    ".nuxt",
    ".idea",
    ".vscode",
    "venv",
    ".venv",
    "coverage",
    ".terragrunt-cache",
    ".terraform",
    ".pytest_cache",
    ".ruff_cache",
    "site-packages",
}

SKIP_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tif", ".tiff",
    ".zip", ".gz", ".tgz", ".bz2", ".xz", ".tar", ".7z", ".rar",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp3", ".mp4", ".avi", ".mov", ".mkv", ".wav", ".flac",
    ".class", ".o", ".a", ".so", ".dll", ".exe", ".bin", ".pyc", ".pyo",
    ".min.css", ".jar",
}

TEXT_EXTS = {".md", ".markdown", ".txt", ".rst", ".asciidoc", ".adoc", ".html", ".htm"}
PDF_EXTS = {".pdf"}

# ---------------------------------------------------------------------------
# Classification maps
# ---------------------------------------------------------------------------

# (regex, content_type) — first hit wins; ordered most specific first
CONTENT_TYPE_HINTS = [
    (r"false[ -]positive|not[ -]a[ -]bug|won'?t[ -]fix|invalid report|n/a report|duplicate", "false_positive"),
    (r"- \[[x ]\]|\[[x ]\]|checkbox", "checklist"),
    (r"\bchecklist\b", "checklist"),
    (r"\bmethodology\b|\bworkflow\b|how to (hunt|test|find)|step[- ]by[- ]step", "methodology"),
    (r"\bmind[- ]map\b|mindmap|threat model", "methodology"),
    (r"\bcase[ -]study\b", "case_study"),
    (r"\bpo[cs]?\b|proof of concept|reproduc|steps? to reproduce|replication", "poc"),
    (r"\breport\b|\bwrite[- ]?up\b|bounty bulletin|disclosure", "report"),
    (r"\bremediation\b|\bhow to (fix|prevent|mitigate)\b|\bfix\b|\bmitigation\b|patching|secure coding", "remediation"),
    (r"\bCVE-?\d{4}-\d{4,7}\b|\bCVSS\b", "vulnerability_class"),
    (r"\bconfigur\b|\breference\b|\bspec(ification)?\b|\bcheat[- ]sheet\b|\btaxonomy\b|\bvrt\b|\bcwe\b", "reference"),
]

# (regex, vuln, category, agents) — ordered by priority; first match is primary
VULN_MAP = [
    (r"broken[ -]object[ -]level|\bbola\b|\bidor\b|insecure[ -]direct[ -]object", "IDOR/BOLA", "Authorization", ["api", "authz"]),
    (r"broken[ -]function[ -]level|\bbfla\b|function[- ]level", "BFLA", "Authorization", ["api", "authz"]),
    (r"cross[- ]tenant|tenant[ -]isolation|multi[- ]tenan", "Cross-Tenant Access", "Authorization", ["api", "authz"]),
    (r"privilege escalation|priv[- ]?esc|\bprivesc\b|role escalation", "Privilege Escalation", "Authorization", ["authz"]),
    (r"broken[ -]access[ -]control|access control", "Broken Access Control", "Authorization", ["api", "authz", "web"]),
    (r"mass assignment", "Mass Assignment", "API", ["api"]),
    (r"\bgql\b|graphql|introspection|persisted query|query batching|query cost|query depth", "GraphQL Flaw", "API", ["api"]),
    (r"\bsqli\b|sql injection", "SQL Injection", "Server-Side Injection", ["web"]),
    (r"nosql injection|\bnosql\b|\$where|\$regex", "NoSQL Injection", "Server-Side Injection", ["web"]),
    (r"command injection|os command|remote code exec|\brce\b", "Command Injection/RCE", "Server-Side Injection", ["web"]),
    (r"\bssti\b|server[- ]side template|template injection|jinja2|twig|freemarker", "SSTI", "Server-Side Injection", ["web"]),
    (r"\bxxe\b|xml external entit", "XXE", "Server-Side Injection", ["web"]),
    (r"ldap injection", "LDAP Injection", "Server-Side Injection", ["web"]),
    (r"xpath injection", "XPath Injection", "Server-Side Injection", ["web"]),
    (r"deseriali|pickle|phpggc|ysoserial|binaryformatter|jndi|log4j|log4shell|gadget chain|__wakeup|__reduce__", "Insecure Deserialization/Log4Shell", "Server-Side Injection", ["web"]),
    (r"\bsaml\b|xml signature wrapping|\bxsw\b|assertion consumer|signature stripping|nameid", "SAML/SSO Flaw", "Authentication", ["auth", "authz"]),
    (r"\boauth\b|\boidc\b|redirect_uri|authorization code|scope.*enforcement|account[- ]link", "OAuth/OIDC Flaw", "Authentication", ["auth", "authz"]),
    (r"password reset|forgot password|reset token|password reset poison|re-set[ -]password", "Password Reset Flaw", "Authentication", ["auth", "authz"]),
    (r"email change|account recovery|email verification", "Account Recovery/Email Change Flaw", "Authentication", ["auth", "authz"]),
    (r"\bmfa\b|2fa|multi[- ]factor|otp|one[- ]time pass|codes?.*replay", "MFA/2FA Bypass", "Authentication", ["auth", "authz"]),
    (r"session fixation|session manag|session token|logout.*invalidat|session.*not.*invalidat", "Session Management Flaw", "Authentication", ["auth", "authz"]),
    (r"\bjwt\b|json web token|alg[=: ]*none|rs256.*hs256|rs[0-9]+.*hs[0-9]+|kid injection|jku.*inject", "JWT Attacks", "Authentication", ["api", "auth", "authz"]),
    (r"host[- ]header|host header injection|absolute[- ]url.*host|routing[- ]based ssrf", "Host Header Injection", "Server Security Attacks", ["web", "authz"]),
    (r"\bcrlf\b|carriage return|line feed", "CRLF Injection", "Server Security Attacks", ["web"]),
    (r"http request smuggling|request smuggling|\bcl\.te\b|\bte\.cl\b|\bh2\.cl\b", "HTTP Request Smuggling", "Server Security Attacks", ["web"]),
    (r"cache poison|web cache deception|\bwcd\b|cache deceive|unkeyed", "Web Cache Poisoning/Deception", "Server Security Attacks", ["web"]),
    (r"\bssrf\b|server[- ]side request forgery|internal port scan.*url", "SSRF", "Server Security Attacks", ["web", "api"]),
    (r"path traversal|directory traversal|\blfi\b|\blocalfile\b|local file inclusion|remote file inclusion|\brfi\b|php filter chain|phar://", "Path Traversal/LFI/RFI", "Server Security Attacks", ["web"]),
    (r"file upload|webshell|polyglot|svg.*s?cript|zip[ -]slip", "Unrestricted File Upload", "Server Security Attacks", ["web"]),
    (r"rate limit|brute force|credential stuffing|lockout|otp.*brute|password.*spray|timing.*oracle|user enumer", "Missing/Bypassed Rate Limiting", "Server Security Attacks", ["api", "authz", "web", "business-logic"]),
    (r"race condition|toctou|time[ -]of[ -]check|double[ -]spend|double redeem|single[- ]packet|concurrent request|first[- ]sequence[- ]sync", "Race Condition/TOCTOU", "Business Logic", ["business-logic"]),
    (r"business logic|coupon|redemption|voucher|sign[- ]?up|invite|membership|entitlement|billing|subscription|checkout|pricing|refund|order|approval|workflow skipping|state tamper", "Business Logic Flaw", "Business Logic", ["business-logic"]),
    (r"webhook|blind.*callback|out[- ]of[- ]band|\boob\b|dns callback|interactsh|collaborator", "OOB/Blind Channel", "Server Security Attacks", ["web", "api"]),
    (r"prototype pollu|__proto__|constructor.*prototype", "Prototype Pollution", "Client-side Attacks", ["client-side", "web", "api"]),
    (r"postmessage|post[- ]message|sender\.origin", "PostMessage Flaw", "Client-side Attacks", ["client-side"]),
    (r"dom[- ]clobber|dom clobber", "DOM Clobbering", "Client-side Attacks", ["client-side"]),
    (r"cors|access[- ]control[- ]allow[- ]origin|origin reflection|pre[- ]flight", "CORS Misconfiguration", "Security Misconfiguration", ["client-side"]),
    (r"\bcsrf\b|cross[- ]site request forgery|login csrf|json csrf|websocket csrf|\bcswsh\b|same[- ]lax bypass", "CSRF", "Client-side Attacks", ["client-side", "web"]),
    (r"clickjack|ui[- ]redress|frame.*bust", "Clickjacking/UI Redress", "Client-side Attacks", ["client-side"]),
    (r"open redirect|url redirect|unvalidated redirect", "Open Redirect", "Client-side Attacks", ["client-side", "web"]),
    (r"dom[- ]based xss|\bdomxss\b|reflected xss|stored xss|persistent xss|cross[- ]site scripting|\bxss\b", "XSS", "Client-side Attacks", ["client-side", "web"]),
    (r"subdomain takeover|dangling cname|dangling.*record|service[ -]re[- ]attach|expired.*domain", "Subdomain Takeover", "Infrastructure", ["recon"]),
    (r"dns.*zone[ -]transfer|\baxfr\b|dmarc|\bspf\b|\bdkim\b", "DNS/Email Misconfiguration", "Infrastructure", ["recon"]),
    (r"\bs3\b|bucket|aws key|access key|aws_|iam|cloud storage|gcs|azure blob|misconfigur", "Cloud Misconfiguration", "Infrastructure", ["web", "api"]),
    (r"\bk8s\b|kubernetes|docker|container|kubelet|etcd|docker\.sock|helm", "Container/K8s Misconfiguration", "Infrastructure", ["web"]),
    (r"\bldap\b|\bntlm\b|sharepoint|exchange|\bhype\b|netbios", "Windows/AD/Legacy Flaw", "Infrastructure", ["web"]),
    (r"actuator|heapdump|jolokia|spring[- ]4[- ]shell|whitelabel", "Spring Boot/Actuator Exposure", "Security Misconfiguration", ["web", "api"]),
    (r"debug|source map|\.env|swagger|openapi|directory listing|backup file|trace\.axd|elmah|error[ -]disclosure|stack trace", "Sensitive Data Exposure / Misconfiguration", "Security Misconfiguration", ["web", "api", "recon", "target-intel"]),
    (r"secret|api key|token.*hardcod|hardcoded|credential|client_secret|private key", "Hardcoded/Leaked Secret", "Sensitive Data Exposure", ["web", "api", "client-side", "recon", "target-intel"]),
    (r"apple|ios|android|apk|ipa|frida|jadx|smali|tamper", "Mobile/Desktop Flaw", "Client-side Attacks", ["client-side"]),
]

# technology keyword -> canonical name
TECH_MAP = [
    (r"\breact\b", "React"),
    (r"\bnext\.?js\b", "Next.js"),
    (r"\bvue(\.js)?\b", "Vue.js"),
    (r"\bangular\b", "Angular"),
    (r"\bnode(\.js)?\b|\bexpress\b|fastify|nestjs", "Node.js"),
    (r"\bjava\b|\bspring\b|jsp|servlet", "Java"),
    (r"\bphp\b|\blaravel\b|symfony|wordpress|woocommerce", "PHP"),
    (r"\bpython\b|\bdjango\b|\bflask\b|fastapi|celery", "Python"),
    (r"\bgo(lang)?\b|\bgin\b|\bchi\b", "Go"),
    (r"\bruby(\s*on\s*rails)?\b|\brails\b", "Ruby"),
    (r"\bgraphql\b", "GraphQL"),
    (r"\bjwt\b|\bjson web token\b", "JWT"),
    (r"\boauth\b|\boidc\b", "OAuth/OIDC"),
    (r"\bsaml\b", "SAML"),
    (r"\baws\b|\bs3\b|lambda|cloudfront|cognito", "AWS"),
    (r"\bazure\b|entra|msal", "Azure/M365"),
    (r"\bgcp\b|\bgoogle cloud\b|gcs|cloud run", "GCP"),
    (r"\bkubernetes\b|\bk8s\b", "Kubernetes"),
    (r"\bdocker\b|container", "Docker"),
    (r"\bredis\b", "Redis"),
    (r"\bmongodb\b|mongoose", "MongoDB"),
    (r"\bpostgres(q|ql)?\b", "PostgreSQL"),
    (r"\bmysql\b|mariadb", "MySQL"),
    (r"\bnginx\b", "Nginx"),
    (r"\bapache\b|httpd", "Apache"),
    (r"\bcloudflare\b", "Cloudflare"),
    (r"\bfastly\b", "Fastly"),
    (r"\bsharepoint\b|\biis\b", "SharePoint/IIS"),
    (r"\bactive directory\b|entra id", "Active Directory/Entra ID"),
    (r"\bokta\b", "Okta"),
]

CATEGORY_HINT_MAP = [
    (r"auth|login|password|reset|sso|saml|oauth|oidc|mfa|session", "Authentication"),
    (r"authori|access.?control|permission|role|tenant|admin", "Authorization"),
    (r"api|graphql|rest|swagger|openapi|microservice", "API"),
    (r"business|logic|payment|checkout|billing|coupon|workflow|entitlement|race", "Business Logic"),
    (r"client|browser|javascript|dom|cors|csrf|xss|frontend|mobile", "Client-side Attacks"),
    (r"inject|sqli|nosql|ssti|xxe|rce|command|ldap|xpath|deserial", "Server-Side Injection"),
    (r"server|network|smuggling|ssrf|lfi|upload|traversal|smuggling", "Server Security Attacks"),
    (r"cloud|aws|azure|gcp|s3|bucket|k8s|kubernetes|docker|infra", "Infrastructure/Cloud"),
    (r"dns|tls|ssl|subdomain|email|spf|dmarc|infrastructur", "Infrastructure"),
    (r"misconfig|exposed|debug|secret|disclosure|error|leak", "Sensitive Data Exposure / Misconfiguration"),
    (r"checklist|methodology|vulnerability|report|reference|vrt|taxonomy|cve", "Web/API Security"),
]

BUILTIN_SOURCES = {
    "vrt": {
        "title": "Bugcrowd Vulnerability Rating Taxonomy (VRT) reference",
        "category": "Web/API Security",
        "subcategory": "Reporting taxonomy",
        "content_type": "reference",
        "vulnerability": "",
        "technologies": [],
        "tags": ["vrt", "taxonomy", "reporting", "bugcrowd"],
    },
    "always-rejected": {
        "title": "Always-rejected / never-submit bug classes",
        "category": "Web/API Security",
        "subcategory": "Triage",
        "content_type": "false_positive",
        "vulnerability": "",
        "technologies": [],
        "tags": ["triage", "false-positive", "never-submit", "validation"],
    },
    "chain-table": {
        "title": "Conditional chain table (A-to-B escalation map)",
        "category": "Web/API Security",
        "subcategory": "Attack chains",
        "content_type": "reference",
        "vulnerability": "",
        "technologies": [],
        "tags": ["attack-chain", "chaining", "correlation", "escalation"],
    },
    "cvss-guidance": {
        "title": "CVSS scoring guidance for bug bounty reports",
        "category": "Web/API Security",
        "subcategory": "Reporting",
        "content_type": "reference",
        "vulnerability": "",
        "technologies": [],
        "tags": ["cvss", "cvss4", "scoring", "reporting"],
    },
    "report-structure": {
        "title": "Bug bounty report structure (required format)",
        "category": "Web/API Security",
        "subcategory": "Reporting",
        "content_type": "reference",
        "vulnerability": "",
        "technologies": [],
        "tags": ["reporting", "report-format", "markdown", "quality-control"],
    },
}

# Reference files shipped with this KB package (system source)
BUILTIN_DIR = Path(__file__).resolve().parent / "knowledge_refs"


def slugify(text: str, fallback: str = "source") -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug[:64] or fallback


def now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Filesystem helpers
# ---------------------------------------------------------------------------

def ensure_kb() -> None:
    for d in (LIB_DIR, ITEMS_DIR, SCENARIOS_DIR, REPOS_DIR):
        d.mkdir(parents=True, exist_ok=True)
    if not SOURCES_PATH.exists():
        write_json(SOURCES_PATH, {"sources": {}})


def ensure_kb_seeded() -> None:
    """Create directories and the builtin system references once."""
    ensure_kb()
    seed_builtins()


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
    tmp.replace(path)


def read_json(path: Path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def next_item_id() -> str:
    ensure_kb()
    indices = []
    for fp in ITEMS_DIR.glob("KB-*.json"):
        m = re.search(r"(\d+)", fp.name)
        if m:
            indices.append(int(m.group(1)))
    return f"KB-{max(indices, default=0) + 1:04d}"


def next_scenario_id() -> str:
    ensure_kb()
    indices = []
    for fp in SCENARIOS_DIR.glob("KB-SC-*.json"):
        m = re.search(r"(\d+)", fp.name)
        if m:
            indices.append(int(m.group(1)))
    return f"KB-SC-{max(indices, default=0) + 1:04d}"


def content_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


def _iter_edges() -> list[str]:
    import sys

    try:
        import pypdf  # noqa: F401
        return ["pypdf"]
    except Exception:
        pass
    try:
        import PyPDF2  # noqa: F401
        return ["PyPDF2"]
    except Exception:
        return []


def pdf_to_text(path: Path) -> str | None:
    try:
        import pypdf
        reader = pypdf.PdfReader(str(path))
    except Exception:
        try:
            import PyPDF2
            reader = PyPDF2.PdfReader(str(path))
        except Exception:
            return None
    pages = []
    for page in reader.pages:
        try:
            pages.append(page.extract_text() or "")
        except Exception:
            continue
    return "\n".join(pages)


def is_binary_bytes(data: bytes) -> bool:
    sample = data[:8192]
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    return False


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

def classify_content_type(text: str) -> str:
    for pattern, ctype in CONTENT_TYPE_HINTS:
        if re.search(pattern, text, re.IGNORECASE):
            return ctype
    return "vulnerability_class"


def classify_vulnerability(text: str) -> tuple[str, str, list[str]]:
    for pattern, vuln, category, agents in VULN_MAP:
        if re.search(pattern, text, re.IGNORECASE):
            return vuln, category, list(agents)
    return "", "", []


def classify_technologies(text: str) -> list[str]:
    found = []
    for pattern, tech in TECH_MAP:
        if re.search(pattern, text, re.IGNORECASE) and tech not in found:
            found.append(tech)
    return found


def guess_category(text: str, path_parts: list[str]) -> str:
    hay = " ".join(path_parts) + " " + text[:2000]
    for pattern, category in CATEGORY_HINT_MAP:
        if re.search(pattern, hay, re.IGNORECASE):
            return category
    return "Web/API Security"


def extract_tags(text: str) -> list[str]:
    tags = set()
    vuln, _, _ = classify_vulnerability(text)
    if vuln:
        tags.add(vuln.lower().replace(" ", "-"))
    for tech in classify_technologies(text):
        tags.add(tech.lower().split("/")[0])
    for cve in re.findall(r"CVE-\d{4}-\d{4,7}", text, re.IGNORECASE):
        tags.add(cve.lower())
    return sorted(tags)[:20]


# ---------------------------------------------------------------------------
# Parsing / normalization
# ---------------------------------------------------------------------------

def split_sections(text: str) -> list[tuple[str, str]]:
    """Return [(heading, body)] pairs for markdown-ish text."""
    text = text.strip()
    if not text:
        return []
    sections: list[tuple[str, str]] = []
    heading_re = re.compile(r"^\s{0,3}#{1,6}\s+(.*)$", re.MULTILINE)
    matches = list(heading_re.finditer(text))
    if not matches:
        return [("", text)]
    starts = [m.start() for m in matches]
    for i, m in enumerate(matches):
        end = starts[i + 1] if i + 1 < len(starts) else len(text)
        heading = m.group(1).strip()
        body = text[m.end():end].strip()
        sections.append((heading, body))
    # preamble before the very first heading
    preamble = text[:starts[0]].strip()
    if len(preamble) >= 80:
        sections.insert(0, ("", preamble))
    return [(h, b) for h, b in sections if len(b) >= 40]


def normalize_to_markdown(text: str, ext: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if ext in (".txt",):
        return text
    return text


def _line_has_signal(line: str, keywords: list[str]) -> bool:
    low = line.lower()
    return any(k in low for k in keywords)


def extract_matching_lines(body: str, keywords: list[str], limit: int = 6) -> list[str]:
    out = []
    for line in body.splitlines():
        line = line.strip().lstrip("-* ").strip()
        if len(line) < 8 or len(line) > 300:
            continue
        if _line_has_signal(line, keywords) and line not in out:
            out.append(line)
        if len(out) >= limit:
            break
    return out


# ---------------------------------------------------------------------------
# Items
# ---------------------------------------------------------------------------

def write_item(item: dict) -> str:
    item_id = item["item_id"]
    write_json(ITEMS_DIR / f"{item_id}.json", item)
    return item_id


def source_slug_of(item: dict) -> str:
    return item.get("source", "")


def remove_source(slug: str) -> dict:
    ensure_kb()
    removed = {"items": 0, "scenarios": 0, "library_dirs": []}
    lib_dir = LIB_DIR / slug
    if lib_dir.exists():
        shutil.rmtree(lib_dir)
        removed["library_dirs"].append(str(lib_dir.relative_to(ROOT)))
    for fp in list(ITEMS_DIR.glob("KB-*.json")):
        item = read_json(fp)
        if source_slug_of(item) == slug:
            fp.unlink()
            removed["items"] += 1
    for fp in list(SCENARIOS_DIR.glob("KB-SC-*.json")):
        scenario = read_json(fp)
        if scenario.get("source") == slug:
            fp.unlink()
            removed["scenarios"] += 1
    sources = read_json(SOURCES_PATH)
    if slug in sources.get("sources", {}):
        del sources["sources"][slug]
        write_json(SOURCES_PATH, sources)
    refresh_index()
    return removed


# ---------------------------------------------------------------------------
# Source import
# ---------------------------------------------------------------------------

def clone_or_fetch(url: str, slug: str) -> Path:
    gitlab_raw = re.sub(r"/-/blob/(?P<ref>[^/]+)/(?P<rest>.+)", r"/-/raw/\g<ref>/\g<rest>", url)
    if gitlab_raw != url:
        return _fetch_file(gitlab_raw, slug)
    if re.search(r"\.(md|markdown|txt|rst|html|pdf)(\?.*)?$", urllib.parse.urlparse(url).path, re.IGNORECASE):
        return _fetch_file(url, slug)
    dest = REPOS_DIR / slug
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run(
            ["git", "clone", "--depth", "1", url, str(dest)],
            capture_output=True,
            text=True,
            timeout=300,
        )
    except FileNotFoundError:
        raise RuntimeError("git is not installed; cannot clone repository URL")
    if proc.returncode != 0:
        raise RuntimeError(f"git clone failed: {proc.stderr.strip()} / {proc.stdout.strip()}")
    return dest


def _fetch_file(url: str, slug: str) -> Path:
    parsed = urllib.parse.urlparse(url)
    name = Path(parsed.path).name or f"{slug}.md"
    dest = REPOS_DIR / slug / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        urllib.request.urlretrieve(url, str(dest))
    except Exception as exc:
        raise RuntimeError(f"failed to download {url}: {exc}")
    return dest


def _walk_useful_files(root: Path) -> list[Path]:
    files = []
    for path in sorted(root.rglob("*")):
        parts = {p.lower() for p in path.relative_to(root).parts}
        if not path.is_file():
            continue
        if parts & SKIP_DIRS:
            continue
        name = path.name
        if name.startswith(".") or name.endswith(("~", ".tmp", ".bak", ".swp", ".orig", ".rej")):
            continue
        if name in (".DS_Store", "Thumbs.db"):
            continue
        ext = path.suffix.lower()
        if ext in SKIP_EXTS:
            continue
        if path.stat().st_size == 0:
            continue
        if path.stat().st_size > MAX_ITEM_BYTES:
            continue
        if ext in TEXT_EXTS | PDF_EXTS:
            files.append(path)
            continue
        # unknown extension: allow if it reads as UTF-8 text and is small
        if path.stat().st_size <= 200_000:
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if not is_binary_bytes(data) and data.strip():
                try:
                    data.decode("utf-8")
                    files.append(path)
                except Exception:
                    continue
    return files


def _read_file_text(path: Path) -> str | None:
    ext = path.suffix.lower()
    if ext in PDF_EXTS:
        return pdf_to_text(path)
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return None


CATEGORY_AGENTS = {
    "Client-side Attacks": ["client-side"],
    "Authentication": ["authz"],
    "Authorization": ["authz", "api"],
    "API": ["api"],
    "Business Logic": ["business-logic"],
    "Server-Side Injection": ["web"],
    "Server Security Attacks": ["web"],
    "Infrastructure": ["recon", "web"],
    "Infrastructure/Cloud": ["web", "api"],
    "Sensitive Data Exposure / Misconfiguration": ["web", "api"],
    "Web/API Security": ["web", "api", "authz"],
}


def agent_fallback(category: str, ctype: str = "") -> list[str]:
    if ctype in ("reference",) and category == "Web/API Security":
        return ["reporter", "validator-review", "manager", "web", "api", "authz", "business-logic", "client-side", "recon"]
    if ctype in ("false_positive",):
        return ["validator-review", "reporter"]
    return CATEGORY_AGENTS.get(category, ["web", "api"])


def import_source(
    source: str,
    name: str | None = None,
    category_hint: str | None = None,
    scenarioize: bool = True,
    force: bool = False,
    max_items: int = 4000,
) -> dict:
    ensure_kb_seeded()
    sources = read_json(SOURCES_PATH)
    sources_map = sources.setdefault("sources", {})

    is_url = "://" in source or source.startswith("git@")
    slug = name or slugify(urllib.parse.urlparse(source).netloc + "-" + Path(urllib.parse.urlparse(source).path).stem if is_url else Path(source).name)
    if not slug:
        slug = "source"
    slug = slugify(slug, fallback="source")
    if slug in sources_map and not force:
        raise RuntimeError(
            f"source '{slug}' is already imported. Use --force to re-import (this removes its previous items)."
        )
    if slug in sources_map and force:
        remove_source(slug)

    provenance = {"type": "url" if is_url else "local-dir", "source": source, "root_dir": str(REPOS_DIR / slug)}

    if is_url:
        root = clone_or_fetch(source, slug)
        provenance["root_dir"] = str(root.relative_to(ROOT))
    else:
        local = Path(source).expanduser().resolve()
        if not local.is_dir():
            raise RuntimeError(f"local source is not a directory: {local}")
        root = local
        provenance["root_dir"] = str(local)

    files = _walk_useful_files(root)
    if not files:
        raise RuntimeError("no usable security-knowledge files found in source (all skipped as binary/build/cache/temp)")

    skipped = len(files)
    processed = 0
    created_items = 0
    created_scenarios = 0
    dedup_seen: set[str] = set()
    for path in files:
        text = _read_file_text(path)
        if text is None or not text.strip():
            continue
        skipped -= 1
        h = content_hash(text)
        if h in dedup_seen:
            skipped += 1
            continue
        dedup_seen.add(h)
        rel = path.relative_to(root)
        lib_dir = LIB_DIR / slug / rel.parent
        lib_name = rel.name if rel.suffix.lower() in (".md", ".markdown", ".txt") else rel.name + ".md"
        lib_file = lib_dir / lib_name
        lib_file.parent.mkdir(parents=True, exist_ok=True)
        header = (
            f"<!-- sys:kb source={source} source_path={rel} -->\n"
        )
        if not lib_file.exists():
            lib_file.write_text(header + normalize_to_markdown(text, path.suffix), encoding="utf-8")
        else:
            lib_file.write_text(header + normalize_to_markdown(text, path.suffix), encoding="utf-8")

        sections = split_sections(text)
        path_parts = list(rel.parts)
        for heading, body in sections:
            title_source = heading or rel.stem.replace("_", " ").replace("-", " ").title()
            title = title_source if len(title_source) > 2 else rel.name
            hay = f"{title}\n{body}"
            vuln, category, agents = classify_vulnerability(hay)
            ctype = classify_content_type(hay)
            if not category:
                category = category_hint or guess_category(hay, path_parts)
            techs = classify_technologies(hay)
            tags = extract_tags(hay)
            if not vuln:
                agents = agent_fallback(category, ctype)
            body_path = str(lib_file.relative_to(ROOT))
            item = {
                "item_id": next_item_id(),
                "title": title[:180],
                "category": category,
                "subcategory": str(rel.parent) if str(rel.parent) != "." else "",
                "content_type": ctype,
                "vulnerability": vuln,
                "technologies": techs,
                "agents": agents,
                "tags": tags,
                "source": slug,
                "source_path": str(rel),
                "references": [],
                "summary": body[:600].replace("\n", " ").strip(),
                "body_path": body_path,
                "body_section": heading,
                "body_excerpt": body[:1000].replace("\n", " "),
                "created_at": now_iso(),
            }
            write_item(item)
            created_items += 1
            if scenarioize:
                for sc in build_scenarios(item, body, vuln, agents):
                    write_json(SCENARIOS_DIR / f"{sc['scenario_id']}.json", sc)
                    created_scenarios += 1
            processed += 1
            if processed >= max_items:
                break

    sources_map[slug] = {
        "name": slug,
        "kind": provenance["type"],
        "location": source,
        "imported_at": now_iso(),
        "files": len(files),
        "items": created_items,
        "scenarios": created_scenarios,
        "skipped": skipped,
        "category_hint": category_hint or "",
    }
    write_json(SOURCES_PATH, sources)
    refresh_index()
    return {"slug": slug, "files": len(files), "items": created_items, "scenarios": created_scenarios, "skipped": skipped, "root": provenance["root_dir"]}


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------

def build_scenarios(item: dict, body: str, vuln: str, agents: list[str]) -> list[dict]:
    ctype = item["content_type"]
    if ctype not in ("checklist", "methodology", "vulnerability_class", "attack_scenario", "poc", "case_study", "report"):
        return []
    candidate_triggers = []
    if ctype == "checklist":
        bullets = [l for l in body.splitlines() if re.match(r"^\s*[-*+]", l)]
        candidate_triggers = []
        for b in bullets:
            t = re.sub(r"^\s*[-*+]\s*(\[[ xX]\]\s*)?", "", b).strip()
            if len(t) > 6:
                candidate_triggers.append(t)
    if not candidate_triggers:
        candidate_triggers = [item["title"]]
    scenarios = []
    for trigger in candidate_triggers[:MAX_SCENARIOS_PER_ITEM]:
        pre = extract_matching_lines(body, ["precond", "requir", "needs", "account", "role", "session", "scope", "authenticat", "permission"], 4)
        obs = extract_matching_lines(body, ["observ", "response", "return", "error", "status", "when", "if the", "diff", "200", "403", "redirect", "leak"], 4)
        actions = extract_matching_lines(body, ["test", "send", "request", "payload", "inject", "probe", "replace", "modify", "poison", "craft", "curl", "check"], 5)
        approach = ["Reproduce the baseline request/response for the surface that matches this trigger.",
                    f"Trigger: {trigger[:240]}"]
        for a in actions:
            approach.append(f"- {a}")
        if not actions:
            approach.append("- Apply the exact condition in the trigger and compare baseline vs modified responses.")
        chains = related_chains_for(vuln)
        scenario = {
            "scenario_id": next_scenario_id(),
            "title": f"Scenario: {trigger[:200]}",
            "trigger": trigger[:500],
            "preconditions": pre,
            "observable_behavior": obs,
            "potential_vulnerability": vuln or "Undetermined",
            "testing_approach": approach,
            "expected_behavior": "The server must reject the condition with the documented secure behavior, or the response must not disclose/modify resources the requester is not authorized to touch.",
            "evidence_requirements": ["Baseline response (status, body fingerprint, headers)", "Modified response showing the delta", "Caido request IDs for every probe", "Redacted auth material (names only, no values)", "OOB callback proof for blind classes (SSRF/XXE/Log4Shell)"],
            "validation": ["Confirm baseline vs modified differ ONLY by the intended change", "Verify identity/role/permission of the requesting identity", "Verify ownership of any affected resource", "Minimize the reproduction", "Rule out false positives using the always-rejected KB"],
            "impact": "Determined by the demonstrated capability delta; documented in the finding validation step.",
            "related_vulnerabilities": [],
            "related_attack_chains": chains,
            "source_items": [item["item_id"]],
            "source": item["source"],
            "source_path": item["source_path"],
            "agents": agents or agent_fallback(item.get("category", ""), item.get("content_type", "")),
            "category": item["category"],
            "tags": item.get("tags", []),
            "created_at": now_iso(),
        }
        scenarios.append(scenario)
    return scenarios


CHAIN_LINKS = [
    ("IDOR/BOLA", ["IDOR → BFLA/bfunctional write on same resource", "IDOR → auth bypass → tenant pivot"]),
    ("Privilege Escalation", ["privesc → admin endpoint access → BFLA chain"]),
    ("SSRF", ["SSRF DNS callback → cloud metadata (169.254.169.254 / IMDS) → IAM credential theft"]),
    ("XSS", ["stored/reflected XSS → admin viewing → session hijack → ATO"]),
    ("Open Redirect", ["open redirect → OAuth redirect_uri → authorization-code theft → ATO"]),
    ("Business Logic Flaw", ["business-logic primitive → payment/entitlement bypass → financial impact"]),
    ("Race Condition/TOCTOU", ["race → double redeem/double spend → financial impact"]),
    ("GraphQL Flaw", ["introspection → resolver IDOR → cross-tenant data"]),
    ("SAML/SSO Flaw", ["SAML XSW/comment injection → identity spoofing → admin account takeover"]),
    ("OAuth/OIDC Flaw", ["OAuth scope escalation / redirect_uri → ATO"]),
    ("Password Reset Flaw", ["password-reset poisoning (host header) → token theft → ATO"]),
    ("MFA/2FA Bypass", ["MFA bypass → ATO without second factor"]),
    ("Session Management Flaw", ["session fixation/no-invalidation → persistent ATO"]),
    ("JWT Attacks", ["weak JWT secret → forged admin token → full account takeover"]),
    ("Web Cache Poisoning/Deception", ["cache poisoning → reflected/stored XSS → ATO", "WCD → account data in cached page"]),
    ("HTTP Request Smuggling", ["smuggling → cache poisoning → credential theft"]),
    ("Host Header Injection", ["host header → password-reset poisoning → ATO"]),
    ("Subdomain Takeover", ["subdomain takeover → OAuth redirect_uri → ATO"]),
    ("Cloud Misconfiguration", ["bucket listing → JS bundles → secrets → OAuth credentials"]),
    ("Path Traversal/LFI/RFI", ["traversal → /proc/self/environ → RCE", "log poisoning → RCE"]),
    ("Insecure Deserialization/Log4Shell", ["deserialization/log4shell → RCE"]),
    ("Command Injection/RCE", ["RCE → host compromise → deeper network access"]),
    ("Unrestricted File Upload", ["webshell → RCE", "SVG upload → stored XSS"]),
    ("Prototype Pollution", ["prototype pollution → RCE (Node) or XSS (browser)"]),
    ("Cross-Tenant Access", ["cross-tenant read → cross-tenant mutation → tenant takeover"]),
    ("Sensitive Data Exposure / Misconfiguration", ["secret leak → credential reuse → OAuth/API ATO"]),
]


def related_chains_for(vuln: str) -> list[str]:
    if not vuln:
        return []
    for name, chains in CHAIN_LINKS:
        if vuln == name:
            return chains
    return []


# ---------------------------------------------------------------------------
# Builtin seed (system references)
# ---------------------------------------------------------------------------

def seed_builtins(force: bool = False) -> int:
    ensure_kb()
    existing = {read_json(fp).get("source") for fp in ITEMS_DIR.glob("KB-*.json")}
    if not force and "builtin" in existing:
        return 0
    created = 0
    ref_dir = BUILTIN_DIR
    if not ref_dir.exists():
        return 0
    for key, meta in BUILTIN_SOURCES.items():
        body_file = ref_dir / f"{key}.md"
        if not body_file.exists():
            continue
        body = body_file.read_text(encoding="utf-8")
        if not force and "builtin" in existing:
            continue
        lib_file = LIB_DIR / "builtin" / f"{key}.md"
        lib_file.parent.mkdir(parents=True, exist_ok=True)
        lib_file.write_text(f"<!-- sys:kb source=builtin source_path=scripts/knowledge_refs/{key}.md -->\n" + body, encoding="utf-8")
        item = {
            "item_id": next_item_id(),
            "title": meta["title"],
            "category": meta["category"],
            "subcategory": meta["subcategory"],
            "content_type": meta["content_type"],
            "vulnerability": meta["vulnerability"],
            "technologies": meta["technologies"],
            "agents": meta.get("agents", []) or ["reporter", "validator-review", "manager"],
            "tags": meta["tags"],
            "source": "builtin",
            "source_path": f"scripts/knowledge_refs/{key}.md",
            "references": [],
            "summary": body[:600].replace("\n", " ").strip(),
            "body_path": str(lib_file.relative_to(ROOT)),
            "body_section": "",
            "body_excerpt": body[:1000].replace("\n", " "),
            "created_at": now_iso(),
        }
        write_item(item)
        created += 1
    refresh_index()
    return created


# ---------------------------------------------------------------------------
# Index + search
# ---------------------------------------------------------------------------

def refresh_index() -> None:
    items = []
    for fp in sorted(ITEMS_DIR.glob("KB-*.json")):
        item = read_json(fp)
        items.append({k: item.get(k) for k in ("item_id", "title", "category", "subcategory", "content_type", "vulnerability", "technologies", "agents", "tags", "source", "source_path", "summary", "body_excerpt", "body_path")})
    scenarios = []
    for fp in sorted(SCENARIOS_DIR.glob("KB-SC-*.json")):
        sc = read_json(fp)
        scenarios.append({k: sc.get(k) for k in ("scenario_id", "title", "trigger", "potential_vulnerability", "agents", "category", "tags", "preconditions", "observable_behavior", "testing_approach", "related_attack_chains", "source_items", "source", "source_path")})
    write_json(INDEX_PATH, {"items": items, "scenarios": scenarios, "generated_at": now_iso(), "counts": {"items": len(items), "scenarios": len(scenarios)}})


def _load_index() -> dict:
    ensure_kb_seeded()
    if not INDEX_PATH.exists():
        refresh_index()
    return read_json(INDEX_PATH)


STOPWORDS = {"the", "a", "an", "of", "for", "to", "in", "on", "and", "or", "with", "is", "are", "be", "as", "by", "at", "how", "can", "does", "do", "you", "your", "we", "this", "that", "it", "from", "via", "using", "use", "when", "what", "which", "its", "their"}


def _tokenize(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9][a-z0-9+._/-]{1,40}", text.lower()) if t not in STOPWORDS and len(t) > 2}


def _score(needle: set[str], hay_fields: list[str], extra_terms: list[list[str]]) -> float:
    score = 0.0
    weights = [3.0, 2.0, 1.5, 1.5, 1.2, 1.0, 0.8, 0.6, 0.5, 0.3]
    for field, weight in zip(hay_fields, weights):
        tokens = _tokenize(field or "")
        hit = tokens & needle
        if hit:
            score += weight * len(hit)
    for terms in extra_terms:
        toks = _tokenize(" ".join(terms))
        hit = toks & needle
        if hit:
            score += 1.0 * len(hit)
    return score


def search_items(query: str, category: str | None = None, vuln: str | None = None, tech: str | None = None, agent: str | None = None, content_type: str | None = None, limit: int = DEFAULT_LIMIT) -> list[dict]:
    index = _load_index()
    needle = _tokenize(query or "")
    results = []
    for item in index["items"]:
        if category and category.lower() not in str(item.get("category", "")).lower():
            continue
        if content_type and content_type != item.get("content_type"):
            continue
        if agent and agent not in (item.get("agents") or []):
            continue
        if vuln:
            if str(item.get("vulnerability", "")).lower() != vuln.lower():
                continue
        if tech:
            if not any(tech.lower() in str(t).lower() for t in (item.get("technologies") or [])):
                continue
        if query:
            score = _score(
                needle,
                [item.get("title", ""), item.get("category", ""), item.get("subcategory", ""), item.get("vulnerability", ""), " ".join(item.get("tags") or []), item.get("summary", ""), " ".join(item.get("agents") or []), item.get("source_path", ""), item.get("body_excerpt", "")],
                [(item.get("technologies") or []), (item.get("agents") or [])],
            )
            if score <= 0:
                continue
            item = dict(item)
            item["match_score"] = round(score, 2)
        results.append(item)
    results.sort(key=lambda x: -x.get("match_score", 1.0))
    return results[:limit]


def search_scenarios(query: str | None = None, trigger: str | None = None, agent: str | None = None, vuln: str | None = None, limit: int = DEFAULT_LIMIT) -> list[dict]:
    index = _load_index()
    needle = _tokenize(trigger or query or "")
    results = []
    for sc in index["scenarios"]:
        if agent and agent not in (sc.get("agents") or []):
            continue
        if vuln and str(sc.get("potential_vulnerability", "")).lower() != vuln.lower():
            continue
        if needle:
            score = _score(
                needle,
                [sc.get("trigger", ""), sc.get("title", ""), sc.get("potential_vulnerability", ""), " ".join(sc.get("tags") or []), sc.get("category", ""), " ".join(sc.get("testing_approach") or []), " ".join(sc.get("preconditions") or []), " ".join(sc.get("observable_behavior") or [])],
                [(sc.get("agents") or []), (sc.get("related_attack_chains") or [])],
            )
            if score <= 0:
                continue
            sc = dict(sc)
            sc["match_score"] = round(score, 2)
        results.append(sc)
    results.sort(key=lambda x: -x.get("match_score", 1.0))
    return results[:limit]


def get_item(item_id: str) -> dict | None:
    path = ITEMS_DIR / f"{item_id}.json"
    return read_json(path) if path.exists() else None


def get_scenario(scenario_id: str) -> dict | None:
    path = SCENARIOS_DIR / f"{scenario_id}.json"
    return read_json(path) if path.exists() else None


ROUTE_AGENT_CATEGORIES = {
    "recon": ["recon", "discovery", "fingerprinting", "subdomain", "asset-discovery", "scanning", "infrastructure"],
    "target-intel": ["application-understanding", "js-analysis", "api-discovery", "route-mapping", "flow-mapping", "trust-boundary", "architecture", "recon", "discovery", "javascript", "fingerprinting"],
    "web": ["web", "xss", "sqli", "nosql", "ssti", "ssrf", "xxe", "command-injection", "path-traversal", "file-upload", "open-redirect", "host-header", "csrf", "smuggling", "cache-poisoning", "misconfiguration", "deserialization"],
    "api": ["api", "graphql", "bola", "idor", "bfla", "mass-assignment", "rate-limiting", "tenant-isolation", "jwt", "rest"],
    "auth": ["authentication", "password-reset", "email-change", "session", "mfa", "oauth", "oidc", "saml", "sso", "magic-link", "account-linking", "jwt", "recovery", "registration", "login"],
    "authz": ["authorization", "privesc", "password-reset", "email-change", "oauth", "oidc", "saml", "session", "mfa", "invitation", "membership", "tenant"],
    "business-logic": ["business-logic", "race-condition", "workflow", "entitlement", "coupon", "billing", "subscription", "orders", "approvals", "state-machine"],
    "client-side": ["client-side", "dom", "cors", "postmessage", "open-redirect", "storage", "xss", "javascript", "prototype-pollution", "clickjacking"],
    "validator-review": ["false-positive", "validation", "never-submit", "scope", "reproducibility", "triage"],
    "reporter": ["vrt", "cvss", "reporting", "remediation", "references", "cwe", "taxonomy"],
}


def route_agent(agent: str, limit: int = DEFAULT_LIMIT) -> dict:
    categories = ROUTE_AGENT_CATEGORIES.get(agent, [])
    items, scenarios = [], []
    seen = set()
    for cat in categories:
        for item in search_items(cat, limit=limit * 2):
            if item["item_id"] not in seen:
                seen.add(item["item_id"])
                items.append(item)
    seen_sc = set()
    for cat in categories:
        for sc in search_scenarios(cat, limit=limit * 2):
            if sc["scenario_id"] not in seen_sc:
                seen_sc.add(sc["scenario_id"])
                scenarios.append(sc)
    items = sorted(items, key=lambda x: -x.get("match_score", 0))[:limit]
    scenarios = sorted(scenarios, key=lambda x: -x.get("match_score", 0))[:limit]
    return {
        "agent": agent,
        "suggested_queries": categories,
        "items": items,
        "scenarios": scenarios,
        "item_count": len(items),
        "scenario_count": len(scenarios),
    }


def list_items(content_type: str | None = None, source: str | None = None) -> list[dict]:
    index = _load_index()
    out = []
    for item in index["items"]:
        if content_type and item.get("content_type") != content_type:
            continue
        if source and item.get("source") != source:
            continue
        out.append(item)
    return out


def stats() -> dict:
    index = _load_index()
    sources = read_json(SOURCES_PATH)["sources"] if SOURCES_PATH.exists() else {}
    by_type: dict[str, int] = {}
    by_vuln: dict[str, int] = {}
    by_category: dict[str, int] = {}
    by_agent: dict[str, int] = {}
    for item in index["items"]:
        by_type[item.get("content_type", "other")] = by_type.get(item.get("content_type", "other"), 0) + 1
        if item.get("vulnerability"):
            by_vuln[item["vulnerability"]] = by_vuln.get(item["vulnerability"], 0) + 1
        by_category[item.get("category", "other")] = by_category.get(item.get("category", "other"), 0) + 1
        for a in item.get("agents", []):
            by_agent[a] = by_agent.get(a, 0) + 1
    return {
        "counts": index["counts"],
        "sources": len(sources),
        "source_names": sorted(sources.keys()),
        "by_content_type": by_type,
        "by_vulnerability": by_vuln,
        "by_category": by_category,
        "by_agent": by_agent,
        "index_path": str(INDEX_PATH.relative_to(ROOT)),
    }


def validate_knowledge() -> list[str]:
    errors = []
    if not INDEX_PATH.exists():
        errors.append("knowledge/index.json missing (run 'assess.py kb-refresh')")
        return errors
    index = read_json(INDEX_PATH)
    for item in index.get("items", []):
        if not item.get("item_id"):
            errors.append("knowledge index contains item without item_id")
        body = item.get("body_path")
        if body and not (ROOT / body).exists():
            errors.append(f"knowledge item {item.get('item_id')} missing body file: {body}")
    items_dir = ITEMS_DIR if ITEMS_DIR.exists() else []
    if items_dir:
        for fp in sorted(ITEMS_DIR.glob("KB-*.json")):
            data = read_json(fp)
            for field in ("item_id", "title", "category", "content_type", "source", "source_path"):
                if field not in data:
                    errors.append(f"{fp.name}: missing field {field}")
    return errors