# VulnGuard AI

**AI-assisted HTTP security header scanner with a Gradio interface.**

VulnGuard AI checks a website's HTTP response headers, scores its browser-side security posture, and explains missing or weak protections in plain language. It can use Google Gemini or Groq for an AI-generated analysis, and automatically falls back to built-in rule-based guidance when no AI provider is configured or available.

> **Responsible use:** Only scan websites you own or have explicit permission to assess. VulnGuard AI is a defensive review tool, not a substitute for a full penetration test or professional security audit.

## Features

- **Security header checks** for:
  - `Content-Security-Policy`
  - `Strict-Transport-Security`
  - `X-Frame-Options`
  - `X-Content-Type-Options`
  - `Referrer-Policy`
  - `Permissions-Policy`
  - `Cross-Origin-Opener-Policy`
  - `Cross-Origin-Resource-Policy`
  - `X-XSS-Protection` (legacy)
- **Weighted scoring** that prioritizes high-impact headers such as CSP and HSTS.
- **AI analysis (optional)** via Google Gemini or Groq, with structured JSON results covering an executive summary, overall risk, findings, severity, business impact, and remediation steps.
- **Rule-based fallback** so scans still produce useful findings and recommendations without any API key.
- **Gradio web UI** for entering a target URL and viewing the report in the browser.
- **SSRF protections**, including URL validation, blocking of private/internal IP ranges, redirect validation, response-size limits, and request timeouts.
- **Cookie and information-disclosure checks**, including flags on `Set-Cookie` and detection of exposed `Server` / `X-Powered-By` headers.

## Tech Stack

- Python 3
- [Gradio](https://www.gradio.app/) — web interface
- [Requests](https://requests.readthedocs.io/) — HTTP client
- Google Gemini API *(optional)*
- Groq API *(optional)*

## Getting Started

### 1. Clone the repository

```bash
git clone https://github.com/ujumarjamil1-commits/VulnGuard-AI.git
cd VulnGuard-AI
```

### 2. Install dependencies

```bash
pip install gradio requests
```

### 3. (Optional) Configure an AI provider

Set one of the following environment variables to enable AI-generated analysis. If neither is set, VulnGuard AI uses its built-in rule-based analysis.

```bash
# Google Gemini
export GEMINI_API_KEY="your-gemini-api-key"

# or Groq
export GROQ_API_KEY="your-groq-api-key"
```

On Windows (PowerShell):

```powershell
$env:GEMINI_API_KEY = "your-gemini-api-key"
# or
$env:GROQ_API_KEY = "your-groq-api-key"
```

> Never commit real API keys to version control. Keep them in environment variables or a local, untracked `.env` file.

### 4. Run the app

```bash
python vulnguard-ai-backend-v2.py
```

Then open the local Gradio URL printed in your terminal, enter a website URL (for example `https://example.com`), and click **Scan Website**.

## How It Works

1. The target URL is validated and checked against private/internal address ranges to reduce SSRF risk.
2. VulnGuard AI sends an HTTP request (following a limited number of validated redirects) and collects the response headers.
3. Each security header is graded, and a weighted score (0–100) is calculated.
4. Findings are analyzed by Gemini or Groq when an API key is available; otherwise, deterministic rule-based recommendations are generated.
5. The report summarizes overall risk, key findings with severity, and prioritized remediation guidance.

## Project Structure

```text
VulnGuard-AI/
├── vulnguard-ai-backend-v2.py   # Scanner backend and Gradio UI
├── README.md                    # Project documentation
└── LICENSE                      # MIT License
```

## Limitations

- Header analysis covers only one part of web application security. A high score does not guarantee a site is secure.
- Results reflect the headers returned for the scanned URL at scan time; different paths, authentication states, or CDNs may return different headers.
- AI-generated analysis can be incomplete or inaccurate. Verify recommendations before applying them in production.

## Contributing

Contributions are welcome. To propose a change:

1. Fork the repository.
2. Create a feature branch: `git checkout -b feature/your-change`
3. Commit your changes with a clear message.
4. Open a pull request describing what you changed and why.

Please do not include API keys, credentials, or scan results for third-party systems in issues or pull requests.

## License

This project is licensed under the [MIT License](LICENSE).
