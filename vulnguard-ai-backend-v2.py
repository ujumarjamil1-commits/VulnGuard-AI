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
        self._in_form = False
        self._form_has_password = False
        self._form_has_csrf = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        data = {k.lower(): (v or "") for k, v in attrs}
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
    }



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

def analyse(data: ScanData) -> dict[str, Any]:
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

    tls = ssl_audit(data.final_url)
    for msg in tls.get("issues", []):
        score -= 10
        issues.append({"title": f"SSL/TLS: {msg}", "risk": "Certificate/TLS kamzori se connection trust aur privacy risk barhta hai.", "fix": "Valid certificate renew karo, TLS 1.2+ enable karo aur purane TLS band karo."})
    score = max(0, min(100, score))
    level = "🟢 Low Risk" if score >= 80 else "🟡 Medium Risk" if score >= 50 else "🔴 High Risk"
    safe_headers = {
        k: v for k, v in data.headers.items()
        if k.lower() not in {"set-cookie", "authorization", "cookie"}
    }
    return {
        "target": data.final_url,
        "status_code": data.status_code,
        "score": score,
        "risk_level": level,
        "issues": issues,
        "cookies": cookies,
        "html_signals": signals,
        "safe_headers": safe_headers,
        "ssl_tls": tls,
    }


def rule_based_report(result: dict[str, Any]) -> str:
    lines = [
        "🛡️ VulnGuard AI Report",
        f"Target: {result['target']}",
        f"Status: {result['status_code']}",
        "=" * 35,
        "",
    ]
    if result["issues"]:
        for issue in result["issues"]:
            lines += [f"❌ {issue['title']}", f"   Risk: {issue['risk']}", f"   Fix: {issue['fix']}", ""]
    else:
        lines += ["✅ Koi major header/cookie issue nahi mila.", ""]
    tls=result.get("ssl_tls",{})
    lines += [f"🔐 SSL/TLS: {tls.get('tls_version','N/A')} | Expiry: {tls.get('certificate_expiry','N/A')} | Days: {tls.get('days_remaining','N/A')}", "", fix_snippets(result), ""]
    lines += [
        "=" * 35,
        f"Security Score: {result['score']}/100",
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


def _llm_prompt(result: dict[str, Any]) -> str:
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
evidence par Roman Urdu mein report likho. Koi exploit steps, password attack,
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


def llm_report(result: dict[str, Any]) -> str | None:
    prompt = _llm_prompt(result)
    provider = os.environ.get("LLM_PROVIDER", "auto").lower()
    attempts = []
    if provider in {"auto", "gemini"}:
        attempts.append(("Gemini", _secret("GEMINI_API_KEY"), _gemini))
    if provider in {"auto", "groq"}:
        attempts.append(("Groq", _secret("GROQ_API_KEY"), _groq))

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

def scan(url: str) -> str:
    try:
        data = fetch_public_url(url)
        result = analyse(data)
    except Exception as exc:
        return f"Error: {exc}"

    base = rule_based_report(result)
    ai = llm_report(result)
    if ai and ai.startswith("🤖"):
        return base + "\n\n" + ai
    if ai:
        return base + "\n\n" + ai
    return (
        base
        + "\n\nℹ️ Rule-based fallback: real AI ke liye Colab Secrets mein "
          "GEMINI_API_KEY ya GROQ_API_KEY add karo. Key code mein mat likho."
    )


def scan_with_files(url: str):
    try:
        data=fetch_public_url(url); result=analyse(data)
    except Exception as exc:
        return f"Error: {exc}", None, None
    base=rule_based_report(result); ai=llm_report(result)
    text=base+"\n\n"+(ai or "ℹ️ Rule-based fallback: GEMINI_API_KEY ya GROQ_API_KEY add karo.")
    json_path,pdf_path=make_reports(result,text)
    return text,json_path,pdf_path

def launch() -> None:
    import gradio as gr

    gr.Interface(
        fn=scan_with_files,
        inputs=gr.Textbox(label="Website URL", placeholder="example.com"),
        outputs=[gr.Textbox(label="AI Report", lines=28), gr.File(label="Download JSON Report"), gr.File(label="Download PDF Report")],
        title="🛡️ VulnGuard AI",
        description="Authorised website ka URL likho. Real AI ke liye Colab Secrets mein GEMINI_API_KEY ya GROQ_API_KEY add karo.",
    ).launch(share=True)


if __name__ == "__main__":
    launch()
