"""
VulnGuard AI v2 — Real LLM-powered HTTP security header scanner.

Colab use:
1. Runtime > Run all (or run this cell).
2. Optional but recommended for REAL AI analysis: add one secret in
   Colab's left sidebar (key icon) named GEMINI_API_KEY or GROQ_API_KEY.
   Never paste an API key into the code or share it in chat.
3. Without a key the tool still works, but clearly labels its output
   "Rule-based fallback" instead of pretending to be AI.

Safety: only scan websites you own or are authorised to test. Private,
loopback and link-local targets are blocked to reduce SSRF abuse.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import socket
import ssl
import json
import tempfile
import pathlib
from datetime import datetime, timezone
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlparse

import requests

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "weight": 12,
        "risk": "Attacker user ko fake HTTP site par le ja sakta hai.",
        "fix": "HSTS header on karo: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    "Content-Security-Policy": {
        "weight": 12,
        "risk": "XSS attack se hacker script chala sakta hai.",
        "fix": "CSP header lagao, pehle report-only mode mein test karke.",
    },
    "X-Frame-Options": {
        "weight": 12,
        "risk": "Clickjacking se user dhoke se click karega.",
        "fix": "X-Frame-Options: DENY ya CSP frame-ancestors lagao.",
    },
    "X-Content-Type-Options": {
        "weight": 12,
        "risk": "Browser galat file type samajh sakta hai.",
        "fix": "X-Content-Type-Options: nosniff lagao.",
    },
    "Referrer-Policy": {
        "weight": 12,
        "risk": "Doosri sites ko sensitive URL information leak ho sakti hai.",
        "fix": "Referrer-Policy: strict-origin-when-cross-origin lagao.",
    },
    "Permissions-Policy": {
        "weight": 12,
        "risk": "Camera, microphone aur location jaisi browser features zyada open reh sakti hain.",
        "fix": "Permissions-Policy se ghair-zaroori features band karo, maslan camera=(), microphone=(), geolocation=().",
    },
}

SERVER_FIX = {
    "risk": "Server version dekh kar hacker purani kamzori dhoondh sakta hai.",
    "fix": "Server header hide karo aur software hamesha updated rakho.",
}

MAX_BODY_BYTES = 200_000
MAX_REDIRECTS = 5
USER_AGENT = "VulnGuardAI/2.0 (authorised security check)"


@dataclass
class ScanData:
    requested_url: str
    final_url: str
    status_code: int
    headers: dict[str, str]
    set_cookie_headers: list[str] = field(default_factory=list)
    html: str = ""


# ---------------------------------------------------------------------------
# URL safety + fetching
# ---------------------------------------------------------------------------

def normalise_url(url: str) -> str:
    url = (url or "").strip()
    if not url:
        raise ValueError("URL khaali hai.")
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Sirf sahi http:// ya https:// URL allowed hai.")
    if parsed.username or parsed.password:
        raise ValueError("URL mein username/password allowed nahi hai.")
    return url


def assert_public_host(hostname: str) -> None:
    """Block localhost/private targets (basic SSRF protection)."""
    host = hostname.rstrip(".").lower()
    if host in {"localhost"} or host.endswith(".local"):
        raise ValueError("Local/private target blocked hai. Sirf public authorised site scan karo.")
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ValueError(f"Domain resolve nahi hua: {hostname}") from exc
    if not infos:
        raise ValueError(f"Domain resolve nahi hua: {hostname}")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise ValueError("Local/private target blocked hai. Sirf public authorised site scan karo.")


def _set_cookie_values(response: requests.Response) -> list[str]:
    raw_headers = getattr(getattr(response, "raw", None), "headers", None)
    if raw_headers is not None:
        for method in ("get_all", "getlist"):
            getter = getattr(raw_headers, method, None)
            if getter:
                try:
                    values = getter("Set-Cookie")
                    if values:
                        return list(values)
                except Exception:
                    pass
    value = response.headers.get("Set-Cookie")
    return [value] if value else []


def fetch_public_url(url: str) -> ScanData:
    """Fetch with manual redirects so every hop is safety-checked."""
    current = normalise_url(url)
    session = requests.Session()
    for _ in range(MAX_REDIRECTS + 1):
        parsed = urlparse(current)
        assert_public_host(parsed.hostname or "")
        response = session.get(
            current,
            timeout=10,
            allow_redirects=False,
            stream=True,
            headers={"User-Agent": USER_AGENT},
        )
        if response.status_code in {301, 302, 303, 307, 308}:
            location = response.headers.get("Location")
            response.close()
            if not location:
                raise ValueError("Redirect mila lekin Location header missing hai.")
            current = normalise_url(urljoin(current, location))
            continue

        body = response.raw.read(MAX_BODY_BYTES + 1, decode_content=True) or b""
        response.close()
        html = body[:MAX_BODY_BYTES].decode("utf-8", errors="ignore")
        return ScanData(
            requested_url=url,
            final_url=current,
            status_code=response.status_code,
            headers=dict(response.headers),
            set_cookie_headers=_set_cookie_values(response),
            html=html,
        )
    raise ValueError("Bohat zyada redirects hain.")


# ---------------------------------------------------------------------------
# Cookie + HTML checks
# ---------------------------------------------------------------------------

def parse_cookies(set_cookie_headers: list[str]) -> list[dict[str, Any]]:
    cookies = []
    for raw in set_cookie_headers:
        parts = [p.strip() for p in raw.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        attrs = {}
        flags = set()
        for part in parts[1:]:
            if "=" in part:
                key, value = part.split("=", 1)
                attrs[key.strip().lower()] = value.strip()
            else:
                flags.add(part.lower())
        cookies.append(
            {
                "name": name,  # value intentionally never stored/reported
                "secure": "secure" in flags,
                "httponly": "httponly" in flags,
                "samesite": attrs.get("samesite", "missing"),
            }
        )
    return cookies


class _SignalParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms = 0
        self.password_forms = 0
        self.forms_with_csrf_hint = 0
        self.inline_scripts = 0
        self.mixed_content = 0
        self.external_without_sri = 0
        self.insecure_form_actions = 0
        self.trackers = 0
        self.source_maps = 0
        self.generator = ""
        self.external_domains = set()
        self._base_host = ""
        self._in_form = False
        self._form_has_password = False
        self._form_has_csrf = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        data = {k.lower(): (v or "") for k, v in attrs}
        if tag == "meta" and data.get("name", "").lower() == "generator":
            self.generator = data.get("content", "")[:120]
        if tag == "form" and data.get("action", "").lower().startswith("http://"):
            self.insecure_form_actions += 1
        resource = data.get("src") or data.get("href") or ""
        if resource:
            host = urlparse(resource).hostname
            if host:
                self.external_domains.add(host)
            if tag in {"script", "link"} and resource.startswith(("http://", "https://", "//")) and not data.get("integrity"):
                self.external_without_sri += 1
            low = resource.lower()
            if any(x in low for x in ("google-analytics", "googletagmanager", "facebook.net", "connect.facebook", "hotjar", "clarity.ms")):
                self.trackers += 1
            if low.split("?")[0].endswith(".js.map"):
                self.source_maps += 1
        if tag == "form":
            self.forms += 1
            self._in_form = True
            self._form_has_password = False
            self._form_has_csrf = False
        elif tag == "input" and self._in_form:
            if data.get("type", "").lower() == "password":
                self._form_has_password = True
            name = data.get("name", "").lower()
            if "csrf" in name or "authenticity_token" in name:
                self._form_has_csrf = True
        elif tag == "script" and not data.get("src"):
            self.inline_scripts += 1
        for attr in ("src", "href"):
            if data.get(attr, "").lower().startswith("http://"):
                self.mixed_content += 1

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._in_form:
            self.password_forms += int(self._form_has_password)
            self.forms_with_csrf_hint += int(self._form_has_csrf)
            self._in_form = False


SECRET_PATTERNS = [
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bsk-[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]


def html_signals(html: str, final_url: str) -> dict[str, Any]:
    parser = _SignalParser()
    try:
        parser.feed(html or "")
    except Exception:
        pass
    secret_hits = sum(len(pattern.findall(html or "")) for pattern in SECRET_PATTERNS)
    return {
        "forms": parser.forms,
        "password_forms": parser.password_forms,
        "forms_with_csrf_hint": parser.forms_with_csrf_hint,
        "inline_scripts": parser.inline_scripts,
        "mixed_content_refs": parser.mixed_content,
        "possible_exposed_secret_patterns": secret_hits,  # count only, never values
        "password_form_over_http": parser.password_forms > 0 and final_url.lower().startswith("http://"),
        "external_without_sri": parser.external_without_sri,
        "insecure_form_actions": parser.insecure_form_actions,
        "third_party_trackers": parser.trackers,
        "source_map_refs": parser.source_maps,
        "generator": parser.generator,
        "external_domains": sorted(parser.external_domains)[:30],
        "sensitive_comment_hints": len(re.findall(r"<!--[^>]*(?:todo|password|secret|staging|internal|api[_-]?key)[^>]*-->", html or "", re.I)),
        "tech_fingerprint": detect_tech(html or "", parser.generator),
    }




def detect_tech(html: str, generator: str = "") -> list[str]:
    low = (html or "").lower(); found=[]
    checks=[("WordPress",("wp-content","wp-includes","wordpress")),("Next.js",("__next_data__","/_next/")),("Laravel",("laravel","csrf-token")),("Shopify",("cdn.shopify.com","shopify")),("jQuery",("jquery",)),("Bootstrap",("bootstrap",))]
    if generator: found.append(generator)
    for name, needles in checks:
        if any(n in low for n in needles) and name not in found: found.append(name)
    return found[:8]

def csp_analysis(csp: str | None) -> list[str]:
    if not csp: return []
    issues=[]
    if "'unsafe-inline'" in csp: issues.append("CSP mein 'unsafe-inline' hai")
    if "'unsafe-eval'" in csp: issues.append("CSP mein 'unsafe-eval' hai")
    if re.search(r"(?:^|;)\s*(?:default-src|script-src)\s+[^;]*\*(?:\s|;|$)", csp): issues.append("CSP script/default source mein wildcard * hai")
    if "object-src" not in csp: issues.append("CSP mein object-src missing hai")
    if "base-uri" not in csp: issues.append("CSP mein base-uri missing hai")
    return issues

def smart_csp(result: dict[str, Any]) -> str:
    domains=result.get("html_signals",{}).get("external_domains",[])
    https_domains=" ".join("https://"+d for d in domains[:12])
    extra=(" "+https_domains) if https_domains else ""
    return f"default-src 'self'{extra}; script-src 'self'{extra}; style-src 'self' 'unsafe-inline'{extra}; img-src 'self' data:{extra}; font-src 'self' data:{extra}; connect-src 'self'{extra}; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'"

def _doh(name: str, rtype: str) -> dict[str, Any]:
    r=requests.get("https://cloudflare-dns.com/dns-query",params={"name":name,"type":rtype},headers={"accept":"application/dns-json"},timeout=8)
    r.raise_for_status(); return r.json()

def dns_email_audit(hostname: str) -> dict[str, Any]:
    out={"spf":False,"dmarc":False,"dkim_common_selector":False,"dnssec_ad":False,"issues":[]}
    try:
        txt=_doh(hostname,"TXT"); answers=[a.get("data","") for a in txt.get("Answer",[])]
        out["spf"]=any("v=spf1" in a.lower() for a in answers); out["dnssec_ad"]=bool(txt.get("AD"))
        dmarc=_doh("_dmarc."+hostname,"TXT"); out["dmarc"]=any("v=dmarc1" in a.get("data","").lower() for a in dmarc.get("Answer",[]))
        for selector in ("default","google","selector1","selector2"):
            d=_doh(f"{selector}._domainkey.{hostname}","TXT")
            if any("v=dkim1" in a.get("data","").lower() or "p=" in a.get("data","").lower() for a in d.get("Answer",[])):
                out["dkim_common_selector"]=True; break
    except Exception as exc:
        out["error"]=type(exc).__name__; return out
    if not out["spf"]: out["issues"].append("SPF record missing")
    if not out["dmarc"]: out["issues"].append("DMARC record missing")
    if not out["dkim_common_selector"]: out["issues"].append("Common DKIM selector nahi mila (custom selector ho sakta hai)")
    if not out["dnssec_ad"]: out["issues"].append("DNSSEC validation signal nahi mila")
    return out

def wellknown_audit(final_url: str) -> dict[str, Any]:
    parsed=urlparse(final_url); base=f"{parsed.scheme}://{parsed.netloc}"
    out={"security_txt":False,"robots_sensitive_paths":[],"issues":[]}
    for path,key in (("/.well-known/security.txt","security_txt"),("/robots.txt","robots")):
        try:
            data=fetch_public_url(base+path)
            if key=="security_txt": out[key]=data.status_code==200 and "contact:" in data.html.lower()
            elif data.status_code==200:
                for line in data.html.splitlines():
                    low=line.lower()
                    if low.startswith("disallow:") and any(x in low for x in ("admin","backup","config","private",".env")):
                        out["robots_sensitive_paths"].append(line.split(":",1)[1].strip()[:80])
        except Exception:
            pass
    if not out["security_txt"]: out["issues"].append("/.well-known/security.txt missing ya Contact missing")
    if out["robots_sensitive_paths"]: out["issues"].append("robots.txt sensitive paths reveal karta hai")
    return out

COMPLIANCE_RULES=[("Content-Security-Policy","OWASP A03 Injection / ASVS V14"),("Strict-Transport","OWASP A02 Cryptographic Failures"),("Cookie","OWASP A07 Auth Failures"),("secret","OWASP A02 / PCI-DSS Req. 3"),("HTTPS","OWASP A02 / PCI-DSS Req. 4"),("Server","OWASP A05 Security Misconfiguration"),("X-Frame","OWASP A05 Security Misconfiguration"),("CORS","OWASP A01 Broken Access Control"),("SPF","Email spoofing / DMARC policy"),("DMARC","Email spoofing / DMARC policy")]
def add_compliance(issues):
    for issue in issues:
        issue["compliance"]=next((tag for needle,tag in COMPLIANCE_RULES if needle.lower() in issue["title"].lower()),"OWASP A05 Security Misconfiguration")
    return issues


# ---------------------------------------------------------------------------
# Grade cards: SecurityHeaders-style + SSL Labs-style + Sucuri SiteCheck-style
# (VulnGuard's own grading; not affiliated with those services)
# ---------------------------------------------------------------------------

def grade_from_score(score: float) -> str:
    """A+..F grade, SecurityHeaders/SSL Labs style thresholds."""
    for cut, grade in ((95, "A+"), (85, "A"), (70, "B"), (55, "C"), (40, "D"), (25, "E")):
        if score >= cut:
            return grade
    return "F"


def header_audit(headers: dict[str, str]) -> dict[str, Any]:
    """Header-by-header table + grade, like SecurityHeaders.com."""
    ci = {k.lower(): v for k, v in (headers or {}).items()}
    rows, warnings = [], []
    for header in SECURITY_HEADERS:
        value = ci.get(header.lower())
        warn = ""
        if value:
            low = value.lower()
            if header == "Strict-Transport-Security":
                m = re.search(r"max-age\s*=\s*(\d+)", low)
                if not m or int(m.group(1)) < 31536000:
                    warn = "max-age 31536000 (1 saal) se kam hai"
                elif "includesubdomains" not in low:
                    warn = "includeSubDomains missing hai"
                elif "preload" not in low:
                    warn = "preload missing hai (optional, magar A+ ke liye chahiye)"
            elif header == "Content-Security-Policy":
                csp_warns = csp_analysis(value)
                warn = "; ".join(csp_warns)
            elif header == "X-Frame-Options" and low.strip() not in {"deny", "sameorigin"}:
                warn = "Value DENY ya SAMEORIGIN hona chahiye"
            elif header == "X-Content-Type-Options" and low.strip() != "nosniff":
                warn = "Value sirf nosniff hona chahiye"
            elif header == "Referrer-Policy" and low.strip() in {"unsafe-url", "no-referrer-when-downgrade"}:
                warn = "Ye policy zyada URL information leak karti hai"
            elif header == "Permissions-Policy" and "=" not in value:
                warn = "Policy khaali lagti hai, features band karo maslan camera=()"
        if warn:
            warnings.append(f"{header}: {warn}")
        rows.append({
            "header": header,
            "status": "present" if value else "missing",
            "value": (value[:160] if value else ""),
            "warning": warn,
        })
    missing = [r["header"] for r in rows if r["status"] == "missing"]
    header_score = max(0, 100 - 15 * len(missing) - 6 * len(warnings))
    modern = {}
    for extra in ("Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy",
                  "Cross-Origin-Resource-Policy", "Cache-Control"):
        modern[extra] = ci.get(extra.lower(), "")[:120]
    informational = {k: ci[k][:120] for k in
                     ("server", "x-powered-by", "x-aspnet-version", "via", "x-generator")
                     if ci.get(k)}
    return {
        "grade": grade_from_score(header_score),
        "score": header_score,
        "present": [r["header"] for r in rows if r["status"] == "present"],
        "missing": missing,
        "warnings": warnings,
        "table": rows,
        "modern_headers": modern,
        "informational_headers": informational,
    }


def cipher_assessment(cipher_name: str | None, tls_version: str | None = None) -> dict[str, Any]:
    name = (cipher_name or "").upper()
    weak_tokens = ("RC4", "DES", "3DES", "EXPORT", "NULL", "MD5", "ANON", "ADH", "AECDH")
    weak = any(t in name for t in weak_tokens)
    # TLS 1.3 suites are always forward-secret; TLS1.2 needs ECDHE/DHE.
    forward_secret = bool(name) and (
        (tls_version or "") == "TLSv1.3" or "ECDHE" in name or name.startswith("DHE")
        or "-DHE-" in name or "_DHE_" in name)
    return {"cipher": cipher_name, "weak": weak, "forward_secrecy": forward_secret}


def tls_grade(tls: dict[str, Any]) -> str:
    """SSL Labs-style A+..F from the ssl_audit evidence."""
    if not tls or not tls.get("enabled"):
        return "F"
    if tls.get("valid") is False and not tls.get("tls_version"):
        return "F"
    score = 100
    protocols = tls.get("protocols") or {}
    if protocols.get("TLSv1.0"):
        score -= 25
    if protocols.get("TLSv1.1"):
        score -= 20
    if protocols and not protocols.get("TLSv1.3"):
        score -= 10
    if (tls.get("tls_version") or "") in {"TLSv1", "TLSv1.1", "SSLv3"}:
        score -= 30
    assess = tls.get("cipher_assessment") or cipher_assessment(tls.get("cipher"), tls.get("tls_version"))
    if assess.get("weak"):
        score -= 35
    if tls.get("cipher") and not assess.get("forward_secrecy"):
        score -= 15
    days = tls.get("days_remaining")
    if days is not None and days < 0:
        score -= 60
    elif days is not None and days < 30:
        score -= 15
    if tls.get("self_signed"):
        score -= 40
    if tls.get("hostname_match") is False:
        score -= 40
    return grade_from_score(max(0, score))


def _hostname_matches(host: str, sans: list[str]) -> bool | None:
    if not sans:
        return None
    host = host.lower()
    for san in sans:
        san = san.lower()
        if san == host:
            return True
        if san.startswith("*.") and host.endswith(san[1:]) and host.count(".") == san.count("."):
            return True
    return False


def _tls_protocol_probe(host: str, port: int) -> dict[str, bool]:
    """Try each TLS version separately (SSL Labs-style protocol support)."""
    versions = [("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
                ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)]
    out: dict[str, bool] = {}
    for name, ver in versions:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ver
            ctx.maximum_version = ver
            try:
                ctx.set_ciphers("DEFAULT@SECLEVEL=0")
            except Exception:
                pass
            with socket.create_connection((host, port), timeout=6) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    out[name] = True
        except Exception:
            out[name] = False
    return out


def http_redirect_audit(final_url: str) -> dict[str, Any]:
    """SSL Labs-style: does plain HTTP redirect to HTTPS?"""
    parsed = urlparse(final_url)
    if parsed.scheme != "https" or not parsed.hostname:
        return {"checked": False, "redirects_to_https": False}
    http_url = f"http://{parsed.netloc}{parsed.path or '/'}"
    try:
        assert_public_host(parsed.hostname)
        r = requests.get(http_url, timeout=8, allow_redirects=False,
                         headers={"User-Agent": USER_AGENT})
        location = r.headers.get("Location", "")
        ok = r.status_code in {301, 302, 303, 307, 308} and location.lower().startswith("https://")
        return {"checked": True, "status_code": r.status_code,
                "location": location[:200], "redirects_to_https": ok}
    except Exception as exc:
        return {"checked": False, "error": type(exc).__name__, "redirects_to_https": False}


_WAF_SIGNATURES = [
    ("Cloudflare", ("cf-ray", "cf-cache-status"), ("cloudflare",)),
    ("Sucuri", ("x-sucuri-id", "x-sucuri-cache"), ("sucuri",)),
    ("Akamai", ("x-akamai-transformed",), ("akamai",)),
    ("Imperva/Incapsula", ("x-iinfo",), ("incapsula", "imperva")),
    ("AWS CloudFront", ("x-amz-cf-id",), ("cloudfront",)),
    ("Fastly", ("x-served-by", "x-cache-hits"), ("fastly",)),
    ("Wordfence", (), ("wordfence",)),
]


def _version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", text or "")[:3])


def sitecheck_audit(html: str, headers: dict[str, str], final_url: str,
                    status_code: int) -> dict[str, Any]:
    """Sucuri SiteCheck-style passive malware/outdated-software heuristics.

    Honest limit: no blocklist API key, so blacklist status is NOT checked;
    this only flags suspicious indicators visible in the public page.
    """
    html = html or ""
    low = html.lower()
    ci = {k.lower(): v for k, v in (headers or {}).items()}
    findings: list[dict[str, str]] = []

    def add(severity: str, title: str, detail: str) -> None:
        findings.append({"severity": severity, "title": title, "detail": detail})

    suspicious = [
        (r"eval\s*\(\s*atob\s*\(", "eval(atob(...)) obfuscated script",
         "Encoded code chala raha hai, malware injection ki aam nishani hai."),
        (r"document\.write\s*\(\s*unescape\s*\(", "document.write(unescape(...)) script",
         "Purana obfuscation pattern, injected spam/malware mein milta hai."),
        (r"(coinhive|cryptoloot|minero|coinimp|webminepool)", "Crypto-miner script ka ishara",
         "Visitor ke CPU par mining ho sakti hai."),
        (r"<iframe[^>]*(display\s*:\s*none|width\s*=\s*[\"']?0|height\s*=\s*[\"']?0)",
         "Hidden iframe", "Chhupa iframe aksar malicious redirect/ads ke liye hota hai."),
        (r"<meta[^>]+http-equiv\s*=\s*[\"']refresh[\"'][^>]+url\s*=\s*https?://(?![^\"'>]*"
         + re.escape(urlparse(final_url).hostname or "___") + r")",
         "Meta-refresh redirect doosri site par", "Doorway/spam redirect ki nishani ho sakti hai."),
    ]
    for pattern, title, detail in suspicious:
        if re.search(pattern, low):
            add("high", title, detail)
    if len(re.findall(r"_0x[0-9a-f]{4,}", low)) >= 20:
        add("medium", "Bohat zyada obfuscated JavaScript (_0x variables)",
            "Code jaan-boojh kar chhupaya gaya lagta hai, manual review karo.")
    if re.search(r"[A-Za-z0-9+/=]{2000,}", html):
        add("medium", "Bohat lambi base64 blob page mein hai",
            "Encoded payload ho sakta hai, source check karo.")
    spam_hits = sum(low.count(w) for w in ("viagra", "cialis", "casino bonus", "payday loan"))
    if spam_hits >= 3:
        add("medium", "Spam keywords page mein mile (pharma/casino)",
            "SEO spam injection ki nishani ho sakti hai.")

    # Outdated software (SiteCheck-style), version numbers only.
    outdated = []
    m = re.search(r"jquery[-/. ]?(\d+\.\d+\.\d+)", low)
    if m and _version_tuple(m.group(1)) < (3, 5, 0):
        outdated.append(f"jQuery {m.group(1)} purana hai (3.5.0 se pehle known XSS issues thay)")
    m = re.search(r"angular(?:js)?[-/. ]?(1\.\d+\.\d+)", low)
    if m:
        outdated.append(f"AngularJS {m.group(1)} end-of-life hai")
    m = re.search(r"bootstrap[-/. ]?([0-3]\.\d+\.\d+)", low)
    if m:
        outdated.append(f"Bootstrap {m.group(1)} purana hai")
    gen = re.search(r"wordpress\s*(\d+\.\d+(?:\.\d+)?)", low)
    if gen and _version_tuple(gen.group(1)) < (6, 0):
        outdated.append(f"WordPress {gen.group(1)} bohat purana lagta hai, update karo")
    php = re.search(r"php/(\d+\.\d+)", ci.get("x-powered-by", "").lower())
    if php and _version_tuple(php.group(1)) < (8, 2):
        outdated.append(f"PHP {php.group(1)} end-of-life hai, supported version par jao")
    for item in outdated:
        add("medium", "Outdated software", item)

    waf = []
    server_low = (ci.get("server", "") + " " + ci.get("via", "")).lower()
    for name, header_names, server_needles in _WAF_SIGNATURES:
        if any(h in ci for h in header_names) or any(n in server_low for n in server_needles):
            waf.append(name)
    if status_code >= 500:
        add("medium", f"Website error: HTTP {status_code}", "Server error page public hai, logs check karo.")

    high = [f for f in findings if f["severity"] == "high"]
    if high:
        status = "🔴 Suspicious indicators mile"
    elif findings:
        status = "🟡 Warnings mile"
    else:
        status = "🟢 No malware indicators (heuristic)"
    return {
        "status": status,
        "findings": findings,
        "outdated_software": outdated,
        "waf_cdn_detected": waf,
        "blacklist": "Not checked (blocklist API key nahi) — heuristic scan hai, guarantee nahi",
        "tech_fingerprint": detect_tech(html, ""),
    }


def ssl_audit(url: str, probe: bool = False) -> dict[str, Any]:
    parsed=urlparse(url)
    if parsed.scheme!="https" or not parsed.hostname:
        return {"enabled":False,"valid":False,"grade":"F","issues":["HTTPS nahi hai"]}
    host=parsed.hostname; port=parsed.port or 443
    try:
        assert_public_host(host)
    except Exception as exc:
        return {"enabled":True,"valid":False,"grade":"F","issues":[str(exc)]}
    ctx=ssl.create_default_context()
    try:
        with socket.create_connection((host,port),timeout=10) as sock:
            with ctx.wrap_socket(sock,server_hostname=host) as tls:
                cert=tls.getpeercert(); version=tls.version(); cipher=tls.cipher()
    except Exception as exc:
        return {"enabled":True,"valid":False,"grade":"F","issues":[f"TLS connection/certificate error: {type(exc).__name__}"]}
    def _parse_date(value):
        try:
            return datetime.strptime(value,"%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        except Exception:
            return None
    expiry_dt=_parse_date(cert.get("notAfter","")); start_dt=_parse_date(cert.get("notBefore",""))
    expiry=expiry_dt.isoformat() if expiry_dt else None
    days=(expiry_dt-datetime.now(timezone.utc)).days if expiry_dt else None
    issuer=dict(x[0] for x in cert.get("issuer",[])); subject=dict(x[0] for x in cert.get("subject",[]))
    sans=[v for k,v in cert.get("subjectAltName",[]) if k=="DNS"]
    self_signed=bool(issuer and subject and issuer==subject)
    hostname_match=_hostname_matches(host,sans)
    cipher_name=cipher[0] if cipher else None
    assess=cipher_assessment(cipher_name,version)
    protocols=_tls_protocol_probe(host,port) if probe else {}
    issues=[]
    if version in {"TLSv1","TLSv1.1","SSLv3"}: issues.append(f"Purana TLS version: {version}")
    if protocols.get("TLSv1.0"): issues.append("TLS 1.0 abhi bhi enabled hai (band karo)")
    if protocols.get("TLSv1.1"): issues.append("TLS 1.1 abhi bhi enabled hai (band karo)")
    if protocols and not protocols.get("TLSv1.3"): issues.append("TLS 1.3 support nahi mila")
    if assess["weak"]: issues.append(f"Weak cipher: {cipher_name}")
    if cipher_name and not assess["forward_secrecy"]: issues.append("Forward secrecy nahi hai (ECDHE/DHE cipher use karo)")
    if self_signed: issues.append("Self-signed certificate hai")
    if hostname_match is False: issues.append("Certificate hostname se match nahi karta")
    if days is not None and days<0: issues.append("SSL certificate expire ho chuka hai")
    elif days is not None and days<30: issues.append(f"SSL certificate {days} din mein expire hoga")
    result={"enabled":True,"valid":days is None or days>=0,"tls_version":version,
            "cipher":cipher_name,"cipher_bits":cipher[2] if cipher and len(cipher)>2 else None,
            "cipher_assessment":assess,"protocols":protocols,
            "certificate_expiry":expiry,"certificate_not_before":start_dt.isoformat() if start_dt else None,
            "days_remaining":days,"issuer":issuer,"subject":subject,"san":sans[:20],
            "serial_number":cert.get("serialNumber"),"self_signed":self_signed,
            "hostname_match":hostname_match,"issues":issues}
    result["grade"]=tls_grade(result)
    return result

def fix_snippets(result):
    missing=[i["title"].replace(" MISSING","") for i in result["issues"] if i["title"].endswith(" MISSING")]
    vals={"Strict-Transport-Security":"max-age=31536000; includeSubDomains","Content-Security-Policy":"default-src 'self'; frame-ancestors 'self'","X-Frame-Options":"DENY","X-Content-Type-Options":"nosniff","Referrer-Policy":"strict-origin-when-cross-origin","Permissions-Policy":"camera=(), microphone=(), geolocation=()"}
    if not missing: return "✅ Missing headers nahi, snippet zaroorat nahi."
    nginx="\n".join(f'add_header {h} "{vals.get(h,"")}" always;' for h in missing)
    apache="\n".join(f'Header always set {h} "{vals.get(h,"")}"' for h in missing)
    cf="\n".join(f'{h}: {vals.get(h,"")}' for h in missing)
    return f"🔧 Server Fix Snippets\n\nNginx:\n{nginx}\n\nApache (.htaccess/httpd.conf):\n{apache}\n\nCloudflare Transform Rules > Modify Response Header:\n{cf}"

def make_reports(result, report_text):
    stamp=datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    json_path=f"/tmp/vulnguard-{stamp}.json"; pdf_path=f"/tmp/vulnguard-{stamp}.pdf"
    pathlib.Path(json_path).write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding="utf-8")
    # dependency-free simple PDF (ASCII-safe lines)
    lines=[]
    for raw in report_text.splitlines():
        clean=raw.encode("ascii","ignore").decode()[:110]
        lines.append(clean)
    pages=[lines[i:i+45] for i in range(0,max(len(lines),1),45)]
    objects=[]; page_ids=[]
    # objects: 1 catalog,2 pages,3 font, then page/content pairs
    next_id=4
    for page in pages:
        content="BT /F1 10 Tf 40 800 Td 14 TL "+" ".join(f"({l.replace(chr(92),'').replace('(','').replace(')','')}) Tj T*" for l in page)+" ET"
        objects.append((next_id,f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents {next_id+1} 0 R >>")); page_ids.append(next_id); next_id+=1
        objects.append((next_id,f"<< /Length {len(content)} >>\nstream\n{content}\nendstream")); next_id+=1
    all_objs=[(1,"<< /Type /Catalog /Pages 2 0 R >>"),(2,f"<< /Type /Pages /Kids [{' '.join(str(i)+' 0 R' for i in page_ids)}] /Count {len(page_ids)} >>"),(3,"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")]+objects
    out=b"%PDF-1.4\n"; offsets={}
    for oid,body in sorted(all_objs):
        offsets[oid]=len(out); out+=f"{oid} 0 obj\n{body}\nendobj\n".encode()
    xref=len(out); maxid=max(offsets)
    out+=f"xref\n0 {maxid+1}\n0000000000 65535 f \n".encode()
    for i in range(1,maxid+1): out+=f"{offsets[i]:010d} 00000 n \n".encode()
    out+=f"trailer\n<< /Size {maxid+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode()
    pathlib.Path(pdf_path).write_bytes(out)
    return json_path,pdf_path

# ---------------------------------------------------------------------------
# Scoring + rule-based report
# ---------------------------------------------------------------------------

def analyse(data: ScanData, deep: bool = True) -> dict[str, Any]:
    headers_ci = {k.lower(): v for k, v in data.headers.items()}
    score = 100
    issues: list[dict[str, str]] = []

    if data.final_url.lower().startswith("http://"):
        score -= 20
        issues.append({
            "title": "HTTPS nahi hai",
            "risk": "Data plain text mein ja sakta hai aur beech mein badla ja sakta hai.",
            "fix": "Valid TLS certificate lagao aur HTTP ko HTTPS par redirect karo.",
        })

    for header, meta in SECURITY_HEADERS.items():
        if header.lower() not in headers_ci:
            score -= int(meta["weight"])
            issues.append({"title": f"{header} MISSING", "risk": meta["risk"], "fix": meta["fix"]})

    server = headers_ci.get("server")
    if server:
        score -= 8
        issues.append({
            "title": f"Server show ho raha hai: {server}",
            "risk": SERVER_FIX["risk"],
            "fix": SERVER_FIX["fix"],
        })

    cookies = parse_cookies(data.set_cookie_headers)
    cookie_penalty = 0
    for cookie in cookies:
        missing = []
        if not cookie["secure"]:
            missing.append("Secure")
        if not cookie["httponly"]:
            missing.append("HttpOnly")
        if str(cookie["samesite"]).lower() == "missing":
            missing.append("SameSite")
        if missing:
            cookie_penalty += 5
            issues.append({
                "title": f"Cookie '{cookie['name']}' par {', '.join(missing)} missing",
                "risk": "Session cookie chori ya CSRF attack ka risk barh sakta hai.",
                "fix": "Cookie par Secure; HttpOnly; SameSite=Lax (ya zaroorat par Strict) lagao.",
            })
    score -= min(cookie_penalty, 20)

    signals = html_signals(data.html, data.final_url)
    if signals["password_form_over_http"]:
        score -= 15
        issues.append({
            "title": "Password form HTTP par hai",
            "risk": "Password network par plain text mein ja sakta hai.",
            "fix": "Poori site, khaas taur par login, sirf HTTPS par chalao.",
        })
    if signals["possible_exposed_secret_patterns"]:
        score -= 15
        issues.append({
            "title": "HTML mein possible exposed secret pattern mila",
            "risk": "API key/private key public page mein ho to misuse ho sakta hai. Value report mein show nahi ki gayi.",
            "fix": "Secret foran rotate/revoke karo aur server-side environment variable mein rakho.",
        })
    if signals["mixed_content_refs"]:
        score -= 5
        issues.append({
            "title": f"Mixed content references: {signals['mixed_content_refs']}",
            "risk": "HTTPS page HTTP resources load kare to security kamzor hoti hai.",
            "fix": "Sab scripts, images aur links HTTPS par le jao.",
        })


    if headers_ci.get("x-powered-by"):
        score -= 5; issues.append({"title":f"X-Powered-By show ho raha hai: {headers_ci['x-powered-by']}","risk":"Technology version attacker ko target choose karne mein madad deta hai.","fix":"X-Powered-By header hide karo."})
    for msg in csp_analysis(headers_ci.get("content-security-policy")):
        score -= 5; issues.append({"title":msg,"risk":"Kamzor CSP XSS protection ko bypass kar sakti hai.","fix":"Nonce/hash based strict CSP use karo; unsafe-inline/eval aur wildcard hatao."})
    cors=headers_ci.get("access-control-allow-origin",""); creds=headers_ci.get("access-control-allow-credentials","").lower()
    if cors.strip()=="*" and creds=="true":
        score -= 15; issues.append({"title":"CORS wildcard + credentials","risk":"Doosri origins credentialed data access kar sakti hain.","fix":"Sirf trusted origins allowlist karo; wildcard ke saath credentials kabhi na do."})
    elif cors.strip()=="*":
        score -= 5; issues.append({"title":"CORS Access-Control-Allow-Origin: *","risk":"Har origin API response parh sakti hai.","fix":"Agar API public nahi to trusted origins allowlist karo."})
    extra_checks=[("external_without_sri",5,"External script/style bina SRI","CDN compromise ho to malicious code chal sakta hai.","External script/link par integrity + crossorigin lagao."),("insecure_form_actions",10,"Form data HTTP par bhej raha hai","Form data plain text mein leak ho sakta hai.","Form action HTTPS karo."),("sensitive_comment_hints",5,"HTML comments mein sensitive hints","Internal notes/staging/secret hints leak ho sakte hain.","Production HTML comments saaf karo aur secrets rotate karo."),("source_map_refs",5,"JavaScript source map reference mila","Original frontend code asaan se parha ja sakta hai.","Production mein source maps public na rakho.")]
    for key,penalty,title,risk,fix in extra_checks:
        count=int(signals.get(key,0) or 0)
        if count:
            score-=penalty; issues.append({"title":f"{title}: {count}","risk":risk,"fix":fix})
    header_card=header_audit(data.headers)
    sitecheck=sitecheck_audit(data.html,data.headers,data.final_url,data.status_code)
    site_penalty=0
    for finding in sitecheck["findings"]:
        penalty=10 if finding["severity"]=="high" else 5
        site_penalty+=penalty
        issues.append({"title":f"SiteCheck: {finding['title']}","risk":finding["detail"],
                       "fix":"Site files/plugins scan karo, infected/outdated cheez update ya remove karo, phir dobara scan karo."})
    score-=min(site_penalty,25)
    dns_audit={}; wk_audit={}; redirect_audit={}
    if deep:
        host=urlparse(data.final_url).hostname or ""
        if host:
            dns_audit=dns_email_audit(host)
            for msg in dns_audit.get("issues",[]):
                score-=3; issues.append({"title":f"DNS/Email: {msg}","risk":"Email spoofing/DNS trust risk barh sakta hai.","fix":"SPF, DKIM, DMARC aur DNSSEC sahi configure karo."})
        redirect_audit=http_redirect_audit(data.final_url)
        if redirect_audit.get("checked") and not redirect_audit.get("redirects_to_https"):
            score-=5; issues.append({"title":"HTTP, HTTPS par redirect nahi karta","risk":"User plain HTTP par reh sakta hai, data leak/MITM risk hai.","fix":"HTTP ko 301 redirect se HTTPS par bhejo aur HSTS lagao."})
        wk_audit=wellknown_audit(data.final_url)
        for msg in wk_audit.get("issues",[]):
            score-=2; issues.append({"title":f"Well-known: {msg}","risk":"Security contact/sensitive path disclosure issue hai.","fix":"security.txt add karo; robots.txt mein sensitive paths mat likho, access control lagao."})

    tls = ssl_audit(data.final_url, probe=deep)
    tls_penalty = 0
    for msg in tls.get("issues", []):
        tls_penalty += 10
        issues.append({"title": f"SSL/TLS: {msg}", "risk": "Certificate/TLS kamzori se connection trust aur privacy risk barhta hai.", "fix": "Valid certificate renew karo, TLS 1.2+ enable karo aur purane TLS band karo."})
    score -= min(tls_penalty, 25)
    score = max(0, min(100, score))
    level = "🟢 Low Risk" if score >= 80 else "🟡 Medium Risk" if score >= 50 else "🔴 High Risk"
    result_for_csp={"html_signals":signals}
    safe_headers = {
        k: v for k, v in data.headers.items()
        if k.lower() not in {"set-cookie", "authorization", "cookie"}
    }
    return {
        "target": data.final_url,
        "status_code": data.status_code,
        "score": score,
        "grade": grade_from_score(score),
        "grades": {"overall": grade_from_score(score), "headers": header_card["grade"],
                   "tls": tls.get("grade", tls_grade(tls)), "sitecheck": sitecheck["status"]},
        "header_audit": header_card,
        "sitecheck": sitecheck,
        "http_redirect": redirect_audit,
        "risk_level": level,
        "issues": add_compliance(issues),
        "cookies": cookies,
        "html_signals": signals,
        "safe_headers": safe_headers,
        "ssl_tls": tls,
        "dns_email": dns_audit,
        "wellknown": wk_audit,
        "smart_csp_suggestion": smart_csp(result_for_csp),
    }


def rule_based_report(result: dict[str, Any], language: str = "Roman Urdu") -> str:
    grades = result.get("grades") or {}
    header_card = result.get("header_audit") or {}
    sitecheck = result.get("sitecheck") or {}
    tls_card = result.get("ssl_tls") or {}
    lines = [
        "🛡️ VulnGuard AI Report",
        f"Target: {result['target']}",
        f"Status: {result['status_code']}",
        "=" * 35,
        f"🏆 OVERALL GRADE: {result.get('grade', grade_from_score(result['score']))}    Score: {result['score']}/100    {result['risk_level']}",
        f"📋 Headers Grade: {grades.get('headers', '-')}  |  🔐 TLS Grade: {grades.get('tls', '-')}  |  🦠 SiteCheck: {grades.get('sitecheck', '-')}",
        "=" * 35,
        "",
    ]
    if result["issues"]:
        lines.append("🔧 FIX NOW (pehle ye):")
        for i, issue in enumerate(result["issues"][:3], 1):
            lines.append(f"  {i}. {issue['title']}")
            lines.append(f"     Fix: {issue['fix']}")
        lines.append("")
    if header_card.get("table"):
        lines.append(f"📋 Security Headers (grade {header_card.get('grade', '-')})")
        for row in header_card["table"]:
            mark = "✅" if row["status"] == "present" else "❌"
            detail = row["warning"] or (row["value"][:80] if row["value"] else "MISSING")
            lines.append(f"  {mark} {row['header']}: {detail}")
        for name, value in (header_card.get("informational_headers") or {}).items():
            lines.append(f"  ℹ️ {name}: {value}")
        lines.append("")
    if tls_card.get("enabled"):
        protos = tls_card.get("protocols") or {}
        proto_text = "  ".join(f"{'✅' if ok else '❌'} {name}" for name, ok in protos.items()) or "probe nahi hua"
        assess = tls_card.get("cipher_assessment") or {}
        lines += [
            f"🔐 SSL/TLS (grade {tls_card.get('grade', '-')})",
            f"  Protocols: {proto_text}",
            f"  Cipher: {tls_card.get('cipher', 'N/A')} ({tls_card.get('cipher_bits', '?')} bits) | Forward secrecy: {'✅' if assess.get('forward_secrecy') else '❌'} | Weak: {'⚠️ haan' if assess.get('weak') else 'nahi'}",
            f"  Certificate: expiry {tls_card.get('certificate_expiry', 'N/A')} | days {tls_card.get('days_remaining', 'N/A')} | issuer {(tls_card.get('issuer') or {}).get('organizationName', 'N/A')}",
            "",
        ]
    if sitecheck:
        lines.append(f"🦠 SiteCheck: {sitecheck.get('status', '-')}")
        lines.append(f"  WAF/CDN: {', '.join(sitecheck.get('waf_cdn_detected') or []) or 'detect nahi hua'}")
        for finding in sitecheck.get("findings") or []:
            lines.append(f"  {'🔴' if finding['severity'] == 'high' else '🟡'} {finding['title']}")
        lines.append(f"  Blacklist: {sitecheck.get('blacklist', '')}")
        lines.append("")
    if result["issues"]:
        for issue in result["issues"]:
            lines += [f"❌ {issue['title']}", f"   Risk: {issue['risk']}", f"   Fix: {issue['fix']}", f"   Compliance: {issue.get('compliance','')}", ""]
    else:
        lines += ["✅ Koi major header/cookie issue nahi mila.", ""]
    tls=result.get("ssl_tls",{})
    lines += [f"🧭 Tech: {', '.join(result.get('html_signals',{}).get('tech_fingerprint',[])) or 'Unknown'}", f"📧 DNS/Email: SPF={result.get('dns_email',{}).get('spf')} DMARC={result.get('dns_email',{}).get('dmarc')} DKIM={result.get('dns_email',{}).get('dkim_common_selector')} DNSSEC={result.get('dns_email',{}).get('dnssec_ad')}", f"🧩 Smart CSP Suggestion:\n{result.get('smart_csp_suggestion','')}", "", f"🔐 SSL/TLS: {tls.get('tls_version','N/A')} | Expiry: {tls.get('certificate_expiry','N/A')} | Days: {tls.get('days_remaining','N/A')}", "", fix_snippets(result), ""]
    lines += ["", compliance_summary(result), "", "=" * 35, f"Security Score: {result['score']}/100",
        f"Risk Level: {result['risk_level']}",
        f"Total Issues: {len(result['issues'])}",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Real LLM analysis (Gemini or Groq) with safe fallback
# ---------------------------------------------------------------------------

def _secret(name: str) -> str | None:
    value = os.environ.get(name)
    if value:
        return value
    try:  # Google Colab Secrets
        from google.colab import userdata  # type: ignore

        return userdata.get(name)
    except Exception:
        return None


def _llm_prompt(result: dict[str, Any], language: str = "Roman Urdu") -> str:
    evidence = {
        "target": result["target"],
        "status_code": result["status_code"],
        "score": result["score"],
        "headers": result["safe_headers"],
        "cookies_metadata_only": result["cookies"],
        "html_signals": result["html_signals"],
        "detected_issues": result["issues"],
        "ssl_tls": result.get("ssl_tls"),
        "grade": result.get("grade"),
        "grades": result.get("grades"),
        "header_audit": result.get("header_audit"),
        "sitecheck": result.get("sitecheck"),
        "deterministic_fix_snippets": fix_snippets(result),
    }
    return f"""
Tum ek authorised defensive web-security analyst ho. Sirf neeche diye gaye
evidence par {language} mein report likho. Koi exploit steps, password attack,
ya unauthorised access ki hidayat mat do. Cookie values aur secrets evidence
mein shamil nahi hain; un ka andaza mat lagao.

Report format:
1. Short summary (2 lines)
2. Har issue: khatra kyun hai + exact fix
3. Nginx, Apache aur Cloudflare teeno ke copy-paste fix snippets do
4. Priority order: pehle kya fix karein
5. Aakhri line: Security Score aur Risk Level dobara likho

Evidence:
{evidence}
""".strip()


def _gemini(prompt: str, api_key: str) -> str:
    model = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")
    response = requests.post(
        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
        headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
        json={"contents": [{"parts": [{"text": prompt}]}]},
        timeout=30,
    )
    response.raise_for_status()
    data = response.json()
    return data["candidates"][0]["content"]["parts"][0]["text"].strip()


def _groq(prompt: str, api_key: str) -> str:
    model = os.environ.get("GROQ_MODEL", "llama-3.3-70b-versatile")
    response = requests.post(
        "https://api.groq.com/openai/v1/chat/completions",
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        json={
            "model": model,
            "messages": [
                {"role": "system", "content": "You are a defensive web security analyst."},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.2,
        },
        timeout=30,
    )
    response.raise_for_status()
    return response.json()["choices"][0]["message"]["content"].strip()



def _ollama(prompt: str, _key: str) -> str:
    host=os.environ.get("OLLAMA_HOST","http://localhost:11434").rstrip("/")
    model=os.environ.get("OLLAMA_MODEL","llama3.1")
    r=requests.post(host+"/api/generate",json={"model":model,"prompt":prompt,"stream":False},timeout=60); r.raise_for_status()
    return r.json().get("response","").strip()


def llm_report(result: dict[str, Any], language: str = "Roman Urdu") -> str | None:
    prompt = _llm_prompt(result, language)
    provider = os.environ.get("LLM_PROVIDER", "auto").lower()
    attempts = []
    if provider in {"auto", "gemini"}:
        attempts.append(("Gemini", _secret("GEMINI_API_KEY"), _gemini))
    if provider in {"auto", "groq"}:
        attempts.append(("Groq", _secret("GROQ_API_KEY"), _groq))
    if provider in {"auto", "ollama"} and os.environ.get("OLLAMA_HOST"):
        attempts.append(("Ollama", "local", _ollama))

    errors = []
    for name, key, caller in attempts:
        if not key:
            continue
        try:
            text = caller(prompt, key)
            if text:
                return f"🤖 Real AI Analysis ({name})\n{'=' * 35}\n{text}"
        except Exception as exc:  # never include the key in errors
            errors.append(f"{name}: {type(exc).__name__}")
    if errors:
        return "⚠️ AI API call fail hui (" + ", ".join(errors) + "). Rule-based report neeche hai."
    return None


# ---------------------------------------------------------------------------
# Public scan function + Gradio UI
# ---------------------------------------------------------------------------


def scan(url: str, language: str = "Roman Urdu") -> str:
    try:
        data = fetch_public_url(url); result = analyse(data)
    except Exception as exc:
        return f"Error: {exc}"
    base = rule_based_report(result, language); ai = llm_report(result, language)
    return base + "\n\n" + (ai or "ℹ️ Rule-based fallback: real AI ke liye Colab Secrets mein GEMINI_API_KEY ya GROQ_API_KEY add karo, ya OLLAMA_HOST set karo. Key code mein mat likho.")

def scan_with_files(url: str, language: str = "Roman Urdu", previous_score=None):
    try:
        data=fetch_public_url(url); result=analyse(data)
    except Exception as exc:
        return f"Error: {exc}", None, None, previous_score
    base=rule_based_report(result, language); ai=llm_report(result, language)
    text=base+"\n\n"+(ai or "ℹ️ Rule-based fallback: GEMINI_API_KEY/GROQ_API_KEY/OLLAMA_HOST add karo.")
    if previous_score is not None:
        diff=result["score"]-int(previous_score)
        text+=f"\n\n📈 Before vs After: pehle {previous_score}/100, ab {result['score']}/100, farq {diff:+d}"
    json_path,pdf_path=make_reports(result,text)
    return text,json_path,pdf_path,result["score"]

CODE_SECRET_PATTERNS={
 "AWS access key":re.compile(r"\bAKIA[0-9A-Z]{16}\b"),"Google API key":re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
 "OpenAI-style key":re.compile(r"\bsk-[0-9A-Za-z_-]{20,}\b"),"Private key":re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
 "JWT":re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
 "Hardcoded password":re.compile(r"(?i)(?:password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{4,}['\"]"),
 "Database URL with password":re.compile(r"(?i)(?:postgres|mysql|mongodb)://[^:\s]+:[^@\s]+@")}
def scan_code(code: str) -> str:
    code=code or ""; findings=[]
    for name,pat in CODE_SECRET_PATTERNS.items():
        count=len(pat.findall(code))
        if count: findings.append(f"❌ {name}: {count} (value hidden) — rotate/revoke karke environment variable mein rakho.")
    checks=[("Container root user",r"(?im)^USER\s+root\s*$","Dockerfile mein non-root USER use karo."),("Docker privileged",r"privileged\s*:\s*true","privileged mode hatao."),("Public S3/IAM wildcard",r'"Principal"\s*:\s*"\*"',"IAM/S3 policy ko least-privilege karo."),("TLS verify disabled",r"verify\s*=\s*False","TLS verification on rakho."),("Debug mode",r"(?i)debug\s*=\s*true","Production debug off karo.")]
    for title,pat,fix in checks:
        if re.search(pat,code): findings.append(f"⚠️ {title} — {fix}")
    return "🛡️ Code/Config Audit\n"+"="*35+"\n"+("\n".join(findings) if findings else "✅ Koi known secret/config pattern nahi mila. Manual review phir bhi zaroori hai.")

def parse_dependencies(text: str):
    deps=[]
    text=(text or "").strip()
    try:
        data=json.loads(text)
        for section in ("dependencies","devDependencies"):
            for name,ver in (data.get(section) or {}).items(): deps.append(("npm",name,str(ver).lstrip("^~>=< ")))
        if deps: return deps
    except Exception: pass
    for line in text.splitlines():
        line=line.strip()
        m=re.match(r"^([A-Za-z0-9_.-]+)\s*==\s*([^\s;]+)",line)
        if m: deps.append(("PyPI",m.group(1),m.group(2)))
    return deps

def scan_dependencies(text: str) -> str:
    deps=parse_dependencies(text)
    if not deps: return "Error: requirements.txt (name==version) ya package.json paste karo."
    lines=["📦 Dependency Vulnerability Check (OSV.dev)","="*35]
    for ecosystem,name,version in deps[:50]:
        try:
            r=requests.post("https://api.osv.dev/v1/query",json={"package":{"name":name,"ecosystem":ecosystem},"version":version},timeout=15); r.raise_for_status()
            vulns=r.json().get("vulns",[])
            if vulns: lines.append(f"❌ {name} {version}: {len(vulns)} known vulnerabilities — {', '.join(v.get('id','') for v in vulns[:5])}. Update karo.")
            else: lines.append(f"✅ {name} {version}: OSV mein known vulnerability nahi mili.")
        except Exception as exc: lines.append(f"⚠️ {name} {version}: check fail ({type(exc).__name__})")
    return "\n".join(lines)

def batch_scan(urls_text: str, language: str = "Roman Urdu") -> str:
    urls=[u.strip() for u in re.split(r"[\n,]+",urls_text or "") if u.strip()][:5]
    if not urls: return "Error: kam az kam ek URL likho."
    rows=["📊 Batch Scan Dashboard","="*35]
    for url in urls:
        try:
            result=analyse(fetch_public_url(url)); rows.append(f"Grade {result.get('grade','-')} · {result['risk_level']} {result['score']}/100 — {result['target']} — issues {len(result['issues'])}")
        except Exception as exc: rows.append(f"⚠️ {url}: {exc}")
    return "\n".join(rows)

def fix_assistant(stack: str, question: str, language: str = "Roman Urdu") -> str:
    prompt=f"Tum defensive security fix assistant ho. User ka stack {stack} hai. {language} mein exact step-by-step secure fix do. Exploit steps mat do. Sawal: {question}"
    fake={"target":"fix-assistant","status_code":0,"score":0,"safe_headers":{},"cookies":[],"html_signals":{},"issues":[],"ssl_tls":{}}
    # Reuse providers directly through llm_report is not suitable; simple env-key calls:
    key=_secret("GEMINI_API_KEY")
    if key:
        try: return "🤖 Fix Assistant (Gemini)\n"+_gemini(prompt,key)
        except Exception: pass
    key=_secret("GROQ_API_KEY")
    if key:
        try: return "🤖 Fix Assistant (Groq)\n"+_groq(prompt,key)
        except Exception: pass
    return f"ℹ️ AI key nahi hai. {stack} ke liye pehle scan report ke Nginx/Apache/Cloudflare snippets use karo, phir dobara scan karke Before vs After score check karo."


# --- Advanced: GraphQL / SBOM / Simulator / Compliance / Incident / Multi-agent ---
def graphql_audit(endpoint: str) -> str:
    """Authorised GraphQL endpoint par sirf introspection posture check."""
    try:
        url=normalise_url(endpoint); assert_public_host(urlparse(url).hostname or "")
        r=requests.post(url,json={"query":"query { __schema { queryType { name } } }"},timeout=12,headers={"User-Agent":USER_AGENT})
    except Exception as exc:
        return f"Error: {exc}"
    lines=["🧬 GraphQL Security Audit","="*35,f"Endpoint: {url}",f"Status: {r.status_code}"]
    body=r.text[:5000].lower()
    if "__schema" in body or "querytype" in body:
        lines.append("❌ Introspection enabled lagta hai — production mein disable ya authenticated-only karo.")
    elif r.status_code in {400,401,403}:
        lines.append("✅ Introspection blocked/auth-required lagta hai.")
    else:
        lines.append("ℹ️ Introspection clear confirm nahi hua; manually authorised review karo.")
    headers={k.lower():v for k,v in r.headers.items()}
    if headers.get("access-control-allow-origin")=="*":
        lines.append("⚠️ CORS wildcard hai — trusted origins allowlist karo.")
    lines += ["Checklist: depth/complexity limit, query timeout, rate limit, auth har resolver par, batching limit, error messages mein stack trace hide karo."]
    return "\n".join(lines)

def generate_sbom(text: str):
    deps=parse_dependencies(text)
    if not deps: return "Error: requirements.txt ya package.json paste karo.", None
    components=[]
    for ecosystem,name,version in deps:
        purl_type="pypi" if ecosystem=="PyPI" else "npm"
        components.append({"type":"library","name":name,"version":version,"purl":f"pkg:{purl_type}/{name}@{version}","properties":[{"name":"vulnguard:ecosystem","value":ecosystem}]})
    sbom={"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"metadata":{"tools":[{"vendor":"VulnGuard AI","name":"VulnGuard AI","version":"2.0"}],"timestamp":datetime.now(timezone.utc).isoformat()},"components":components}
    path="/tmp/vulnguard-sbom.cdx.json"; pathlib.Path(path).write_text(json.dumps(sbom,indent=2),encoding="utf-8")
    return f"✅ CycloneDX SBOM tayyar: {len(components)} components", path

def csp_simulator(csp: str, test_url: str, resource_type: str = "script") -> str:
    directives={}
    for part in (csp or "").split(";"):
        bits=part.strip().split()
        if bits: directives[bits[0].lower()]=bits[1:]
    directive={"script":"script-src","style":"style-src","image":"img-src","font":"font-src","connect":"connect-src","frame":"frame-src"}.get(resource_type,"default-src")
    sources=directives.get(directive,directives.get("default-src",[]))
    if not sources: return f"⚠️ {directive}/default-src missing — browser default allow kar sakta hai. Strict CSP lagao."
    host=urlparse(test_url if "://" in test_url else "https://"+test_url).hostname or ""
    allowed=False; reason=""
    for src in sources:
        clean=src.strip("'").lower()
        if clean=="none": reason="'none'"; continue
        if clean=="*": allowed=True; reason="wildcard *"; break
        if clean=="self": reason="'self' (same-origin only; simulator ko site origin nahi diya gaya)"; continue
        if clean in {"https:","http:"} and test_url.lower().startswith(clean+"//"): allowed=True; reason=src; break
        src_host=urlparse(src if "://" in src else "https://"+src).hostname or clean.replace("*.", "")
        if host==src_host or (src.startswith("*.") and host.endswith("."+src_host)) or host.endswith("."+src_host):
            allowed=True; reason=src; break
    return (f"{'✅ ALLOW' if allowed else '⛔ BLOCK'} — {resource_type} {test_url}\nDirective: {directive}: {' '.join(sources)}\nReason: {reason or 'koi matching source nahi'}")

def compliance_summary(result: dict[str, Any]) -> str:
    counts={}
    for issue in result.get("issues",[]):
        tag=issue.get("compliance","OWASP A05")
        counts[tag]=counts.get(tag,0)+1
    lines=["📋 Compliance Mapping Summary","="*35]
    if not counts: lines.append("✅ Koi mapped finding nahi.")
    for tag,count in sorted(counts.items()): lines.append(f"- {tag}: {count} finding(s)")
    lines.append("Frameworks: OWASP Top 10/ASVS, PCI-DSS, ISO 27001 Annex A (indicative mapping, formal audit nahi).")
    return "\n".join(lines)

def incident_playbook(scenario: str, details: str = "") -> str:
    steps={
     "Exposed secret/API key":["Secret foran revoke/rotate karo","Git history/logs se exposure scope check karo","Us key ke usage logs audit karo","Naya secret environment variable/secret manager mein rakho","Dobara scan + team ko inform karo"],
     "Website defaced/compromised":["Site ko maintenance mode mein lo / snapshot lo","Admin passwords + sessions reset karo","Recent files/users/plugins audit karo","Clean backup se restore ya patched version deploy karo","WAF/headers/updates verify karke reopen karo"],
     "Suspicious login":["Account sessions revoke + password reset","MFA enable karo","Login IP/time logs review karo","API keys/tokens rotate karo","Affected data scope document karo"],
     "Vulnerable dependency":["OSV/CVE severity confirm karo","Patched version update + tests chalao","SBOM regenerate karo","Deploy ke baad dobara dependency scan karo"],
    }
    chosen=steps.get(scenario,steps["Exposed secret/API key"])
    return "🚨 Incident Response Playbook\n"+"="*35+f"\nScenario: {scenario}\nDetails: {details or '—'}\n\n"+"\n".join(f"{i}. {step}" for i,step in enumerate(chosen,1))+"\n\nEvidence preserve karo, panic delete mat karo; legal/customer notification zaroorat ho to qualified advisor se confirm karo."

def multi_agent_report(url: str, language: str = "Roman Urdu") -> str:
    try:
        data=fetch_public_url(url); result=analyse(data)
    except Exception as exc: return f"Error: {exc}"
    collector=f"Agent 1 Collector: {result['target']} status {result['status_code']}, score {result['score']}/100, tech {', '.join(result['html_signals'].get('tech_fingerprint',[])) or 'unknown'}"
    auditor="Agent 2 Auditor:\n"+"\n".join(f"- {i['title']} [{i.get('compliance','')}]" for i in result['issues'][:12]) if result['issues'] else "Agent 2 Auditor: major issue nahi mila."
    remediation="Agent 3 Remediation:\n"+fix_snippets(result)+"\n\nSmart CSP:\n"+result.get('smart_csp_suggestion','')
    ai=llm_report(result,language)
    return "\n\n".join(["🤖 Multi-Agent AI Report",collector,auditor,remediation,compliance_summary(result),ai or "ℹ️ LLM key nahi; deterministic agents ne report banayi."])


# --- JWT / OAuth / WAF / White-label / Gamified (v3 additions) ---
import base64 as _b64, html as _html, time as _time
def _b64url_decode(seg):
    seg += "=" * (-len(seg) % 4)
    return _b64.urlsafe_b64decode(seg.encode())
def jwt_analyzer(token: str) -> str:
    token=(token or "").strip()
    parts=token.split(".")
    if len(parts)!=3: return "Error: JWT format galat hai (header.payload.signature chahiye)."
    try:
        header=json.loads(_b64url_decode(parts[0])); payload=json.loads(_b64url_decode(parts[1]))
    except Exception as e: return f"Error: JWT decode nahi hua: {e}"
    findings=[]; score=100
    alg=str(header.get("alg","")).lower()
    if alg in ("none",""): findings.append("CRITICAL: alg=none — signature bypass risk!"); score-=50
    elif alg.startswith("hs"): findings.append(f"WARNING: {header.get('alg')} symmetric hai — secret strong (>=32 chars random) aur server-side hi rakho; RS256/ES256 behtar."); score-=10
    if header.get("kid") and (".." in str(header["kid"]) or "/" in str(header["kid"])): findings.append("WARNING: kid mein path characters — kid injection check karo."); score-=15
    now=int(_time.time()); exp=payload.get("exp"); iat=payload.get("iat")
    if not exp: findings.append("HIGH: exp missing — token kabhi expire nahi hoga."); score-=25
    else:
        life=(exp-(iat or now))/3600
        if exp<now: findings.append("INFO: token expire ho chuka hai.")
        if life>24: findings.append(f"HIGH: token lifetime {life:.0f} hours — access token <=1h, refresh rotation use karo."); score-=20
        elif life>1: findings.append(f"MEDIUM: token lifetime {life:.1f} hours — short rakho."); score-=8
    for f in ("password","secret","ssn","card"):
        if f in payload: findings.append(f"HIGH: payload mein sensitive field '{f}' hai — JWT payload readable hota hai!"); score-=20
    if not payload.get("iss"): findings.append("LOW: iss (issuer) missing."); score-=5
    if not payload.get("aud"): findings.append("LOW: aud (audience) missing."); score-=5
    safe_payload={k:("***" if k in ("password","secret","ssn","card") else v) for k,v in payload.items()}
    return ("🔐 JWT Analyzer (signature verify nahi hota — sirf posture check)\n"+"="*35+
      f"\nHeader: {json.dumps(header)}\nPayload: {json.dumps(safe_payload,default=str)}\nScore: {max(score,0)}/100\n\n"+
      ("\n".join("- "+f for f in findings) if findings else "✅ Koi major issue nahi mila.")+
      "\n\nFix: short expiry, strong alg (RS256/ES256), iss/aud validate karo, sensitive data payload mein mat rakho.")
def oauth_reviewer(config_text: str) -> str:
    t=(config_text or "").lower(); findings=[]; score=100
    if "redirect" in t and ("*" in t.split("redirect",1)[1][:120]): findings.append("CRITICAL: wildcard redirect URI — open redirect / code theft risk."); score-=40
    if "http://" in t and "localhost" not in t: findings.append("HIGH: http:// redirect/callback — HTTPS lazmi."); score-=25
    if "implicit" in t or "response_type=token" in t: findings.append("HIGH: implicit flow purana hai — Authorization Code + PKCE use karo."); score-=20
    if "pkce" not in t and "code_challenge" not in t: findings.append("MEDIUM: PKCE ka zikr nahi — public clients ke liye lazmi."); score-=10
    for sc in ("admin","write","delete","*"):
        if f"scope" in t and sc in t.split("scope",1)[1][:80]: findings.append(f"MEDIUM: broad scope '{sc}' — least privilege rakho."); score-=8; break
    if "state" not in t: findings.append("MEDIUM: state parameter ka zikr nahi — CSRF protection."); score-=10
    return ("🪪 OAuth/SSO Config Review\n"+"="*35+f"\nScore: {max(score,0)}/100\n\n"+
      ("\n".join("- "+f for f in findings) if findings else "✅ Koi major issue nahi mila.")+
      "\n\nBest: exact redirect URIs, Code+PKCE, state+nonce, short scopes, HTTPS only.")
def waf_generator(findings_text: str, platform: str = "Cloudflare") -> str:
    t=(findings_text or "").lower(); rules=[]
    checks=[("x-frame-options","clickjacking"),("content-security-policy","xss"),("strict-transport","downgrade"),("server","info disclosure"),("sql","sqli"),("script","xss")]
    if "x-frame" in t or "clickjack" in t: rules.append(("Clickjacking shield","http.response.headers[\"x-frame-options\"] eq \"\"","ModSecurity: SecRule RESPONSE_HEADERS:X-Frame-Options \"^$\" \"id:1001,phase:3,deny,status:403,msg:'Missing X-Frame-Options'\""))
    if "content-security" in t or "xss" in t: rules.append(("XSS pattern block","(http.request.uri.query contains \"<script\" or http.request.body contains \"<script\")","ModSecurity: SecRule ARGS \"<script\" \"id:1002,phase:2,deny,status:403,msg:'XSS attempt'\""))
    if "sql" in t: rules.append(("SQLi pattern block","(lower(http.request.uri.query) contains \"union select\" or lower(http.request.uri.query) contains \"or 1=1\")","ModSecurity: SecRule ARGS \"(?i)union\\s+select|or\\s+1=1\" \"id:1003,phase:2,deny,status:403,msg:'SQLi attempt'\""))
    if "server" in t or "disclosure" in t: rules.append(("Hide Server header","true (Transform Rule: remove response header Server)","Nginx: server_tokens off;  Apache: ServerTokens Prod"))
    if "strict-transport" in t or "hsts" in t: rules.append(("Force HTTPS/HSTS","not ssl","Cloudflare: Always Use HTTPS + HSTS on (max-age 31536000)"))
    if not rules: rules.append(("Rate limit login","http.request.uri.path contains \"/login\"","Cloudflare Rate Limiting: 10 req/min per IP on /login"))
    out=[f"🧱 WAF Rule Generator ({platform}) — virtual patching, code fix ka substitute nahi","="*35]
    for name,cf,mod in rules:
        out.append(f"\n[{name}]")
        if platform=="Cloudflare": out.append(f"Cloudflare expression:\n{cf}")
        elif platform=="AWS WAF": out.append(f"AWS WAF: managed rule group + custom statement based on:\n{cf}")
        else: out.append(mod)
    out.append("\n⚠️ Pehle Log/Challenge mode mein test karo, phir Block lagao taake legit users na ruken.")
    return "\n".join(out)
def white_label_report(url, company="Your Company", brand_color="#0b5cad", language="Roman Urdu", logo_path=None):
    try:
        data=fetch_public_url(url); result=analyse(data)
    except Exception as e: return f"Error: {e}",None,None
    body=scan(url,language)
    logo_html=""
    if logo_path:
        try:
            raw=pathlib.Path(logo_path).read_bytes(); ext=pathlib.Path(logo_path).suffix.lower().strip(".") or "png"
            logo_html=f'<img src="data:image/{ext};base64,{_b64.b64encode(raw).decode()}" style="max-height:64px">'
        except Exception: logo_html=""
    color=brand_color if re.fullmatch(r"#[0-9a-fA-F]{6}",brand_color or "") else "#0b5cad"
    html_doc=f"""<!doctype html><html><head><meta charset='utf-8'><title>{_html.escape(company)} Security Report</title></head>
<body style='font-family:Arial,sans-serif;margin:40px;color:#222'><div style='border-top:8px solid {color};padding-top:16px'>{logo_html}
<h1 style='color:{color}'>{_html.escape(company)}</h1><h2>Website Security Audit — {_html.escape(result['target'])}</h2>
<p><b>Security Score: {result['score']}/100</b> · Issues: {len(result['issues'])} · Generated by VulnGuard AI</p>
<pre style='white-space:pre-wrap;background:#f6f8fa;padding:16px;border-radius:8px'>{_html.escape(body)}</pre>
<p style='color:#666'>Confidential — authorised defensive audit only.</p></div></body></html>"""
    stamp=datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    hp=f"/tmp/vulnguard-whitelabel-{stamp}.html"; pathlib.Path(hp).write_text(html_doc,encoding="utf-8")
    _,pdf=make_reports(result,f"{company}\n{body}")
    return f"🏷️ White-Label Report tayyar — {company}\nScore: {result['score']}/100, Issues: {len(result['issues'])}\nHTML + PDF download kar lo.",hp,pdf
CHALLENGES={
 "1. Missing Headers Fix":"Neeche insecure Nginx config hai. Saare missing security headers add karke submit karo:\nserver { listen 80; server_name example.com; }",
 "2. Secret Leak Fix":"Code fix karo taake API key hardcode na ho:\nAPI_KEY = 'sk-live-1234567890abcdef'  # TODO remove",
 "3. Cookie Fix":"Cookie secure karo (Secure, HttpOnly, SameSite):\nSet-Cookie: session=abc123; Path=/",
 "4. CSP Fix":"Weak CSP ko strong banao (unsafe-inline/eval hatao):\nContent-Security-Policy: default-src * 'unsafe-inline' 'unsafe-eval'",
}
def challenge_prompt(name): return CHALLENGES.get(name,"")
def grade_challenge(name, answer):
    a=(answer or "").lower(); checks=[]
    if name.startswith("1"): checks=[("hsts","strict-transport-security" in a),("csp","content-security-policy" in a),("x-frame","x-frame-options" in a),("nosniff","x-content-type-options" in a)]
    elif name.startswith("2"): checks=[("env var","environ" in a or "getenv" in a or "process.env" in a),("no hardcoded key","sk-live" not in a)]
    elif name.startswith("3"): checks=[("Secure","secure" in a),("HttpOnly","httponly" in a),("SameSite","samesite" in a)]
    else: checks=[("no unsafe-inline","unsafe-inline" not in a),("no unsafe-eval","unsafe-eval" not in a),("self","'self'" in a),("object-src none","object-src" in a)]
    passed=[c for c,ok in checks if ok]; failed=[c for c,ok in checks if not ok]
    score=int(100*len(passed)/max(len(checks),1))
    badge="🏆 Gold" if score==100 else "🥈 Silver" if score>=60 else "🥉 Try again"
    return f"🎮 Challenge: {name}\nScore: {score}/100 {badge}\n✅ Pass: {', '.join(passed) or '—'}\n❌ Missing: {', '.join(failed) or '—'}"

# --- DB history / Webhook+Bot alerts / Checklist / Mobile (v4 additions) ---
import sqlite3 as _sqlite
DB_PATH=os.environ.get("VULNGUARD_DB","/tmp/vulnguard.db")
def _db():
    conn=_sqlite.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY,url TEXT,score INTEGER,issues INTEGER,ts TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS monitors(id INTEGER PRIMARY KEY,url TEXT,webhook TEXT,last_score INTEGER,ts TEXT)")
    return conn
def save_scan_history(url,score,issues):
    conn=_db(); conn.execute("INSERT INTO scans(url,score,issues,ts) VALUES(?,?,?,?)",(url,int(score),int(issues),datetime.now(timezone.utc).isoformat())); conn.commit(); conn.close()
def scan_history(url=""):
    conn=_db()
    rows=conn.execute("SELECT url,score,issues,ts FROM scans WHERE url LIKE ? ORDER BY id DESC LIMIT 20",("%"+(url or "")+"%",)).fetchall(); conn.close()
    if not rows: return "🗄️ History khaali hai — pehle scan chalao (history auto-save hoti hai)."
    trend=""
    if len(rows)>=2: trend=f"\nTrend: {rows[1][1]} → {rows[0][1]} ({rows[0][1]-rows[1][1]:+d})"
    return "🗄️ Scan History (SQLite)\n"+"="*35+"\n" + "\n".join(f"{r[3][:19]}  {r[0]}  score {r[1]}/100  issues {r[2]}" for r in rows) + trend
def send_webhook(webhook_url, message):
    """Generic webhook (Slack/Discord/custom). URL user apna deta hai; secret chat mein mat bhejo."""
    if not webhook_url or not webhook_url.startswith("https://"): return "Error: webhook https:// URL chahiye."
    try:
        r=requests.post(webhook_url,json={"text":message,"content":message},timeout=10)
        return f"📨 Webhook bheja gaya — HTTP {r.status_code}"
    except Exception as e: return f"Error: webhook fail: {e}"
def telegram_alert(bot_token_env="TELEGRAM_BOT_TOKEN", chat_id="", message=""):
    token=os.environ.get(bot_token_env,"")
    if not token: return f"ℹ️ {bot_token_env} env/Secret set nahi — bot alert skip (token code/chat mein kabhi mat likho)."
    if not chat_id: return "Error: Telegram chat_id chahiye."
    try:
        r=requests.post(f"https://api.telegram.org/bot{token}/sendMessage",json={"chat_id":chat_id,"text":message},timeout=10)
        return f"🤖 Telegram alert — HTTP {r.status_code}"
    except Exception as e: return f"Error: Telegram fail: {e}"
def monitor_once(url, webhook_url="", telegram_chat_id=""):
    """Ek monitoring check: scan + DB save + score gira to webhook/bot alert."""
    try:
        result=analyse(fetch_public_url(url))
    except Exception as e: return f"Error: {e}"
    conn=_db(); prev=conn.execute("SELECT last_score FROM monitors WHERE url=?",(result["target"],)).fetchone()
    save_scan_history(result["target"],result["score"],len(result["issues"]))
    conn.execute("INSERT INTO monitors(url,webhook,last_score,ts) VALUES(?,?,?,?)",(result["target"],webhook_url,result["score"],datetime.now(timezone.utc).isoformat())); conn.commit(); conn.close()
    msg=f"🛡️ VulnGuard Monitor: {result['target']} score {result['score']}/100, issues {len(result['issues'])}"
    alerts=[]
    if prev and result["score"]<prev[0]:
        msg+=f" ⚠️ Score gira: {prev[0]} → {result['score']} (header/config drift?)"
        if webhook_url: alerts.append(send_webhook(webhook_url,msg))
        if telegram_chat_id: alerts.append(telegram_alert(chat_id=telegram_chat_id,message=msg))
    return msg + ("\n" + "\n".join(alerts) if alerts else "\nAlert nahi bheja (score gira nahi ya webhook set nahi).")
CHECKLISTS={
 "SBP / Fintech (Pakistan)":["TLS 1.2+ only, valid certificate, HSTS","PCI-DSS: card data store mat karo, tokenised gateway","MFA admin + customer sensitive actions par","Audit logs + incident response plan","VAPT / security audit schedule","Data encryption at rest + in transit","Access control least-privilege, quarterly review"],
 "E-commerce":["HTTPS everywhere + HSTS/CSP headers","Payment gateway PCI compliant, no card storage","Admin panel MFA + IP restriction","Regular backups + restore test","Dependency/plugin updates schedule","Rate limiting login/checkout par"],
 "Startup SaaS":["Security headers (CSP/HSTS/X-Frame)","Secrets env/secret manager mein, repo mein nahi","Dependency CVE scan CI mein","Backups + monitoring alerts (webhook)","Privacy policy + cookie consent","Incident playbook ready"],
}
def checklist(mode="Startup SaaS", done_text=""):
    items=CHECKLISTS.get(mode,CHECKLISTS["Startup SaaS"])
    done={x.strip().lower() for x in (done_text or "").splitlines() if x.strip()}
    lines=[]; ok=0
    for i,it in enumerate(items,1):
        hit=any(d in it.lower() or it.lower() in d for d in done)
        ok+=hit; lines.append(f"{'✅' if hit else '⬜'} {i}. {it}")
    pct=int(100*ok/len(items))
    return f"📋 {mode} Checklist — {ok}/{len(items)} ({pct}%)\n"+"="*35+"\n"+"\n".join(lines)+"\n\nJo ho gaya hai wo lines likh kar dobara chalao, progress barhega."
def mobile_summary(url):
    """Mobile-friendly short report (WhatsApp/Telegram par bhejne layak)."""
    try: result=analyse(fetch_public_url(url))
    except Exception as e: return f"Error: {e}"
    top=result["issues"][:3]
    return (f"📱 VulnGuard\n{result['target']}\nGrade: {result.get('grade','-')} · Score: {result['score']}/100 · Issues: {len(result['issues'])}\n"+
      ("\n".join(f"• {i['title']}" for i in top) if top else "✅ Major issue nahi")+
      "\nFull report Gradio/PDF mein milegi.")

def launch() -> None:
    import gradio as gr
    with gr.Blocks(title="VulnGuard AI") as demo:
        gr.Markdown("# 🛡️ VulnGuard AI\nAuthorised defensive security auditing suite")
        previous=gr.State(None)
        with gr.Tab("URL Scan"):
            url=gr.Textbox(label="Website URL",placeholder="example.com"); lang=gr.Dropdown(["Roman Urdu","English"],value="Roman Urdu",label="Report Language")
            btn=gr.Button("Scan"); report=gr.Textbox(label="AI Report",lines=28); jf=gr.File(label="Download JSON"); pf=gr.File(label="Download PDF")
            btn.click(scan_with_files,inputs=[url,lang,previous],outputs=[report,jf,pf,previous])
        with gr.Tab("Batch Scan"):
            urls=gr.Textbox(label="URLs (max 5, ek line mein ek)",lines=6); blang=gr.Dropdown(["Roman Urdu","English"],value="Roman Urdu",label="Language"); bout=gr.Textbox(label="Dashboard",lines=12)
            gr.Button("Batch Scan").click(batch_scan,inputs=[urls,blang],outputs=bout)
        with gr.Tab("Code / Config Audit"):
            code=gr.Textbox(label="Code, .env, Dockerfile, Nginx/IAM config paste karo (secrets report mein show nahi honge)",lines=14); cout=gr.Textbox(label="Audit",lines=12)
            gr.Button("Audit Code").click(scan_code,inputs=code,outputs=cout)
        with gr.Tab("Dependency Check"):
            deps=gr.Textbox(label="requirements.txt ya package.json",lines=12); dout=gr.Textbox(label="OSV Result",lines=12)
            gr.Button("Check Dependencies").click(scan_dependencies,inputs=deps,outputs=dout)
        with gr.Tab("Fix Assistant"):
            stack=gr.Dropdown(["WordPress","Next.js","Laravel","Nginx","Apache","Cloudflare","Node.js","Vercel"],value="Nginx",label="Tech Stack")
            q=gr.Textbox(label="Sawal",placeholder="CSP header exact kaise lagaoon?"); flang=gr.Dropdown(["Roman Urdu","English"],value="Roman Urdu",label="Language"); fout=gr.Textbox(label="Fix",lines=14)
            gr.Button("Ask").click(fix_assistant,inputs=[stack,q,flang],outputs=fout)
        with gr.Tab("GraphQL Audit"):
            gql=gr.Textbox(label="Authorised GraphQL Endpoint",placeholder="https://example.com/graphql"); gout=gr.Textbox(label="GraphQL Result",lines=12)
            gr.Button("Audit GraphQL").click(graphql_audit,inputs=gql,outputs=gout)
        with gr.Tab("SBOM"):
            sbom_in=gr.Textbox(label="requirements.txt ya package.json",lines=10); sbom_out=gr.Textbox(label="SBOM Status",lines=4); sbom_file=gr.File(label="Download CycloneDX SBOM")
            gr.Button("Generate SBOM").click(generate_sbom,inputs=sbom_in,outputs=[sbom_out,sbom_file])
        with gr.Tab("CSP Simulator"):
            csp=gr.Textbox(label="Content-Security-Policy",lines=4); test_url=gr.Textbox(label="Test Resource URL",placeholder="https://cdn.example.com/app.js")
            rtype=gr.Dropdown(["script","style","image","font","connect","frame"],value="script",label="Resource Type"); sim_out=gr.Textbox(label="Simulation",lines=8)
            gr.Button("Simulate").click(csp_simulator,inputs=[csp,test_url,rtype],outputs=sim_out)
        with gr.Tab("Compliance + Incident"):
            comp_url=gr.Textbox(label="Compliance Scan URL",placeholder="example.com"); comp_out=gr.Textbox(label="Compliance",lines=12)
            gr.Button("Compliance Summary").click(lambda u: compliance_summary(analyse(fetch_public_url(u))),inputs=comp_url,outputs=comp_out)
            scenario=gr.Dropdown(["Exposed secret/API key","Website defaced/compromised","Suspicious login","Vulnerable dependency"],value="Exposed secret/API key",label="Incident Scenario")
            details=gr.Textbox(label="Details (secret value mat likho)",lines=3); inc_out=gr.Textbox(label="Playbook",lines=14)
            gr.Button("Generate Playbook").click(incident_playbook,inputs=[scenario,details],outputs=inc_out)
        with gr.Tab("Multi-Agent AI"):
            ma_url=gr.Textbox(label="Website URL",placeholder="example.com"); ma_lang=gr.Dropdown(["Roman Urdu","English"],value="Roman Urdu",label="Language"); ma_out=gr.Textbox(label="Multi-Agent Report",lines=24)
            gr.Button("Run Agents").click(multi_agent_report,inputs=[ma_url,ma_lang],outputs=ma_out)

        with gr.Tab("JWT + OAuth"):
            jwt_in=gr.Textbox(label="Sample JWT (real production token mat dalo)",lines=4); jwt_out=gr.Textbox(label="JWT Result",lines=14)
            gr.Button("Analyze JWT").click(jwt_analyzer,inputs=jwt_in,outputs=jwt_out)
            oauth_in=gr.Textbox(label="OAuth config / redirect URIs / scopes paste karo",lines=6); oauth_out=gr.Textbox(label="OAuth Result",lines=12)
            gr.Button("Review OAuth").click(oauth_reviewer,inputs=oauth_in,outputs=oauth_out)
        with gr.Tab("WAF Generator"):
            waf_in=gr.Textbox(label="Findings likho (maslan: missing X-Frame-Options, XSS, SQLi, Server disclosure)",lines=5)
            waf_platform=gr.Dropdown(["Cloudflare","AWS WAF","ModSecurity"],value="Cloudflare",label="Platform"); waf_out=gr.Textbox(label="WAF Rules",lines=16)
            gr.Button("Generate WAF Rules").click(waf_generator,inputs=[waf_in,waf_platform],outputs=waf_out)
        with gr.Tab("White-Label Report"):
            wl_url=gr.Textbox(label="Website URL",placeholder="example.com"); wl_company=gr.Textbox(label="Company Name",value="Your Company")
            wl_color=gr.Textbox(label="Brand Color (hex)",value="#0b5cad"); wl_lang=gr.Dropdown(["Roman Urdu","English"],value="Roman Urdu",label="Language")
            wl_logo=gr.Image(label="Company Logo (optional)",type="filepath"); wl_out=gr.Textbox(label="Status",lines=5)
            wl_html=gr.File(label="Download HTML Report"); wl_pdf=gr.File(label="Download PDF Report")
            gr.Button("Generate Branded Report").click(white_label_report,inputs=[wl_url,wl_company,wl_color,wl_lang,wl_logo],outputs=[wl_out,wl_html,wl_pdf])
        with gr.Tab("Fix-It Challenges"):
            ch_name=gr.Dropdown(list(CHALLENGES),value=list(CHALLENGES)[0],label="Challenge"); ch_prompt=gr.Textbox(label="Task",lines=5,value=challenge_prompt(list(CHALLENGES)[0]))
            ch_name.change(challenge_prompt,inputs=ch_name,outputs=ch_prompt)
            ch_ans=gr.Textbox(label="Apna fix likho",lines=8); ch_out=gr.Textbox(label="Grade",lines=8)
            gr.Button("Submit Fix").click(grade_challenge,inputs=[ch_name,ch_ans],outputs=ch_out)

        with gr.Tab("Monitor + Alerts"):
            mon_url=gr.Textbox(label="Monitor URL",placeholder="example.com"); mon_hook=gr.Textbox(label="Webhook URL (Slack/Discord, optional)",type="password")
            mon_chat=gr.Textbox(label="Telegram Chat ID (optional; bot token Secret TELEGRAM_BOT_TOKEN mein)"); mon_out=gr.Textbox(label="Monitor Result",lines=10)
            gr.Button("Run Monitor Check").click(monitor_once,inputs=[mon_url,mon_hook,mon_chat],outputs=mon_out)
            hist_url=gr.Textbox(label="History filter (URL ka hissa)"); hist_out=gr.Textbox(label="History",lines=12)
            gr.Button("Show History").click(scan_history,inputs=hist_url,outputs=hist_out)
            mob_url=gr.Textbox(label="Mobile Summary URL",placeholder="example.com"); mob_out=gr.Textbox(label="Mobile Report",lines=10)
            gr.Button("Mobile Summary").click(mobile_summary,inputs=mob_url,outputs=mob_out)
        with gr.Tab("Checklist"):
            ck_mode=gr.Dropdown(list(CHECKLISTS),value="Startup SaaS",label="Mode"); ck_done=gr.Textbox(label="Jo items ho gaye, ek line mein ek likho",lines=6)
            ck_out=gr.Textbox(label="Checklist",lines=14)
            gr.Button("Show Checklist").click(checklist,inputs=[ck_mode,ck_done],outputs=ck_out)
    demo.launch(share=True)

def main() -> None:
    parser=argparse.ArgumentParser(description="VulnGuard AI defensive scanner")
    parser.add_argument("--url"); parser.add_argument("--batch",help="comma-separated URLs, max 5")
    parser.add_argument("--code-file"); parser.add_argument("--deps-file")
    parser.add_argument("--language",choices=["Roman Urdu","English"],default="Roman Urdu")
    parser.add_argument("--json",action="store_true",help="URL scan ka JSON output")
    parser.add_argument("--graphql"); parser.add_argument("--sbom-file"); parser.add_argument("--multi-agent")
    parser.add_argument("--csp"); parser.add_argument("--simulate-url"); parser.add_argument("--incident")
    parser.add_argument("--jwt"); parser.add_argument("--oauth-file"); parser.add_argument("--waf",help="findings text"); parser.add_argument("--waf-platform",default="Cloudflare")
    parser.add_argument("--white-label",help="URL"); parser.add_argument("--company",default="Your Company")
    parser.add_argument("--monitor"); parser.add_argument("--webhook",default=""); parser.add_argument("--telegram-chat",default="")
    parser.add_argument("--history",nargs="?",const=""); parser.add_argument("--checklist",choices=list(CHECKLISTS)); parser.add_argument("--mobile")
    args=parser.parse_args()
    if args.url:
        if args.json:
            print(json.dumps(analyse(fetch_public_url(args.url)),indent=2,ensure_ascii=False))
        else: print(scan(args.url,args.language))
    elif args.graphql: print(graphql_audit(args.graphql))
    elif args.multi_agent: print(multi_agent_report(args.multi_agent,args.language))
    elif args.sbom_file: print(generate_sbom(pathlib.Path(args.sbom_file).read_text(errors="ignore"))[0])
    elif args.csp and args.simulate_url: print(csp_simulator(args.csp,args.simulate_url))
    elif args.jwt: print(jwt_analyzer(args.jwt))
    elif args.oauth_file: print(oauth_reviewer(pathlib.Path(args.oauth_file).read_text(errors="ignore")))
    elif args.waf: print(waf_generator(args.waf,args.waf_platform))
    elif args.white_label: print(white_label_report(args.white_label,args.company,language=args.language)[0])
    elif args.monitor: print(monitor_once(args.monitor,args.webhook,args.telegram_chat))
    elif args.history is not None: print(scan_history(args.history))
    elif args.checklist: print(checklist(args.checklist))
    elif args.mobile: print(mobile_summary(args.mobile))
    elif args.incident: print(incident_playbook(args.incident))
    elif args.batch: print(batch_scan(args.batch.replace(",", "\n"),args.language))
    elif args.code_file: print(scan_code(pathlib.Path(args.code_file).read_text(errors="ignore")))
    elif args.deps_file: print(scan_dependencies(pathlib.Path(args.deps_file).read_text(errors="ignore")))
    else: launch()

if __name__ == "__main__":
    main()
