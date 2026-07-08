# A10:2021 — Server-Side Request Forgery (SSRF)

**OWASP:** A10 | **API Top 10:** API7 | **ASVS:** V5.x | **Proactive Control:** C3, C4

## What it is

The server fetches a URL supplied by the user, allowing access to internal services,
cloud metadata endpoints, or port scanning internal networks.

## Hunt patterns

```
# URL fetch from user input
(fetch|axios|got|request|http\.get|urllib|file_get_contents|curl_exec)\s*\(.*(req\.|params|query|body|url|link|src)
new URL\s*\(.*(req\.|params|query)

# Webhook / callback URL
(webhook|callback|redirect|import|fetch).*url
(url|link|src|destination)\s*[:=].*req\.

# Image/PDF from URL
(puppeteer|playwright|pdf|screenshot).*(url|link)
image.*from.*url
```

## High-risk features (audit every instance)

- Webhook URL registration
- "Import from URL" / RSS / feed readers
- PDF generation from HTML URL
- Avatar/logo upload from URL
- OAuth redirect_uri (related — see A01)
- SSRF via XML external entities (XXE) in file parsers

## Cloud metadata targets

Block access to:
- `169.254.169.254` (AWS/GCP/Azure metadata)
- `127.0.0.1`, `localhost`, `[::1]`
- Internal RFC1918 ranges (10.x, 172.16-31.x, 192.168.x)
- `file://` protocol

## Dynamic tests (WSTG-INPV-19)

```
POST /api/webhook { "url": "http://169.254.169.254/latest/meta-data/" }
POST /api/import { "url": "http://127.0.0.1:6379/" }
```

Expect: rejection or no internal response leaked.

## Remediation

- Allowlist outbound domains/IPs (C4)
- Block private IP ranges and metadata URLs
- Disable unnecessary URL schemes (file, gopher, dict)
- Use separate network segment for fetch workers
- Do not return fetched content raw to user (blind SSRF detection)

## ASVS references

- V5.1.4 — URL validation
- V13.4.1 — SSRF protection on server-side fetches
