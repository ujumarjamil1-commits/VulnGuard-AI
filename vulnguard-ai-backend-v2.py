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


def ssl_audit(url: str) -> dict[str, Any]:
    parsed=urlparse(url)
    if parsed.scheme!="https" or not parsed.hostname:
        return {"enabled":False,"issues":["HTTPS nahi hai"]}
    host=parsed.hostname; port=parsed.port or 443
    try:
        assert_public_host(host)
    except Exception as exc:
        return {"enabled":True,"valid":False,"issues":[str(exc)]}
    ctx=ssl.create_default_context()
    try:
        with socket.create_connection((host,port),timeout=10) as sock:
            with ctx.wrap_socket(sock,server_hostname=host) as tls:
                cert=tls.getpeercert(); version=tls.version(); cipher=tls.cipher()
    except Exception as exc:
        return {"enabled":True,"valid":False,"issues":[f"TLS connection/certificate error: {type(exc).__name__}"]}
    expiry=None; days=None
    try:
        expiry_dt=datetime.strptime(cert.get("notAfter",""),"%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        expiry=expiry_dt.isoformat(); days=(expiry_dt-datetime.now(timezone.utc)).days
    except Exception: pass
    issues=[]
    if version in {"TLSv1","TLSv1.1","SSLv3"}: issues.append(f"Purana TLS version: {version}")
    if days is not None and days<0: issues.append("SSL certificate expire ho chuka hai")
    elif days is not None and days<30: issues.append(f"SSL certificate {days} din mein expire hoga")
    return {"enabled":True,"valid":not issues,"tls_version":version,"cipher":cipher[0] if cipher else None,"certificate_expiry":expiry,"days_remaining":days,"issuer":dict(x[0] for x in cert.get("issuer",[])),"issues":issues}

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
    dns_audit={}; wk_audit={}
    if deep:
        host=urlparse(data.final_url).hostname or ""
        if host:
            dns_audit=dns_email_audit(host)
            for msg in dns_audit.get("issues",[]):
                score-=3; issues.append({"title":f"DNS/Email: {msg}","risk":"Email spoofing/DNS trust risk barh sakta hai.","fix":"SPF, DKIM, DMARC aur DNSSEC sahi configure karo."})
        wk_audit=wellknown_audit(data.final_url)
        for msg in wk_audit.get("issues",[]):
            score-=2; issues.append({"title":f"Well-known: {msg}","risk":"Security contact/sensitive path disclosure issue hai.","fix":"security.txt add karo; robots.txt mein sensitive paths mat likho, access control lagao."})

    tls = ssl_audit(data.final_url)
    for msg in tls.get("issues", []):
        score -= 10
        issues.append({"title": f"SSL/TLS: {msg}", "risk": "Certificate/TLS kamzori se connection trust aur privacy risk barhta hai.", "fix": "Valid certificate renew karo, TLS 1.2+ enable karo aur purane TLS band karo."})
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
    lines = [
        "🛡️ VulnGuard AI Report",
        f"Target: {result['target']}",
        f"Status: {result['status_code']}",
        "=" * 35,
        "",
    ]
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
            result=analyse(fetch_public_url(url)); rows.append(f"{result['risk_level']} {result['score']}/100 — {result['target']} — issues {len(result['issues'])}")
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
    demo.launch(share=True)

def main() -> None:
    parser=argparse.ArgumentParser(description="VulnGuard AI defensive scanner")
    parser.add_argument("--url"); parser.add_argument("--batch",help="comma-separated URLs, max 5")
    parser.add_argument("--code-file"); parser.add_argument("--deps-file")
    parser.add_argument("--language",choices=["Roman Urdu","English"],default="Roman Urdu")
    parser.add_argument("--json",action="store_true",help="URL scan ka JSON output")
    parser.add_argument("--graphql"); parser.add_argument("--sbom-file"); parser.add_argument("--multi-agent")
    parser.add_argument("--csp"); parser.add_argument("--simulate-url"); parser.add_argument("--incident")
    args=parser.parse_args()
    if args.url:
        if args.json:
            print(json.dumps(analyse(fetch_public_url(args.url)),indent=2,ensure_ascii=False))
        else: print(scan(args.url,args.language))
    elif args.graphql: print(graphql_audit(args.graphql))
    elif args.multi_agent: print(multi_agent_report(args.multi_agent,args.language))
    elif args.sbom_file: print(generate_sbom(pathlib.Path(args.sbom_file).read_text(errors="ignore"))[0])
    elif args.csp and args.simulate_url: print(csp_simulator(args.csp,args.simulate_url))
    elif args.incident: print(incident_playbook(args.incident))
    elif args.batch: print(batch_scan(args.batch.replace(",", "\n"),args.language))
    elif args.code_file: print(scan_code(pathlib.Path(args.code_file).read_text(errors="ignore")))
    elif args.deps_file: print(scan_dependencies(pathlib.Path(args.deps_file).read_text(errors="ignore")))
    else: launch()

if __name__ == "__main__":
    main()
