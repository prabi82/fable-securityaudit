# Security Audit Report — OMANAIRPORTS

| Field | Value |
|-------|-------|
| **Project** | OMANAIRPORTS (Oman Airports corporate portal) |
| **Airport label** | OMANAIRPORTS |
| **Auditor** | fable-securityaudit |
| **Date** | 2026-08-02 (Asia/Muscat) |
| **Scope** | Live production audit-only: `https://www.omanairports.co.om` (+ `/en`, `/ar`, `/corporateAdmin` exposure) |
| **ASVS Level** | L2 (public corporate portal with PII-capable feedback forms + privileged admin) |
| **Detected stacks** | PHP / Yii2 Advanced (frontend + backend), CKFinder 2.x, Cloudflare, Plesk |
| **Dynamic testing** | Performed (non-destructive WSTG subset on production) |

## Executive summary

Oman Airports’ public corporate site is reachable and serves bilingual (`/en`, `/ar`) Yii2 content behind Cloudflare with generally solid transport security (TLS 1.3, HSTS preload, Secure/HttpOnly session cookies on the frontend). CSRF tokens and reCAPTCHA are present on the corporate admin login and the public contact/feedback form.

However, the **corporate admin login is internet-exposed** at `/corporateAdmin/site/login`, the login page invokes an **obfuscated PHP endpoint** (`/ckfinder/SADF.php?DASf=1`) on every page load, and an **outdated CKFinder 2.x (copyright 2003–2014)** UI/connector is publicly reachable. Content-Security-Policy is effectively non-restrictive (`upgrade-insecure-requests` only). No SEO cloaking or indexed gambling/spam content was confirmed in HTML, sitemap, or crawler-differential checks (hash differences were cache-buster timestamps only).

**Verdict: NO-GO** for a hardened production posture against ASVS L2 expectations for a national airport operator portal, until High findings are remediated or strongly mitigated.

## Verdict

| | |
|---|---|
| **Production readiness** | **NO-GO** |
| **Rationale** | Two open High findings without adequate compensating controls for ASVS L2 admin/sensitive surfaces: unexplained obfuscated PHP beacon on the admin login path, and publicly reachable corporate admin authentication. Additional Medium misconfigurations (weak CSP, insecure ancillary cookies, outdated CKFinder surface) increase exploitability. |
| **Blockers (must fix before GO)** | F-001, F-002 |
| **Recommended fix timeline** | High: ≤ 7 days; Medium: ≤ 30 days; Low/Info: next hardening cycle |

### Go / no-go rubric applied

- [x] No open Critical findings
- [ ] No open High findings (or all mitigated with fix date ≤ 14 days for CONDITIONAL GO) — **failed** (F-001, F-002)
- [ ] ASVS L2 controls verified — **gaps** on admin exposure, session cookie flags, CSP
- [x] Dynamic testing performed or limitation documented

## Threat model summary

| Item | Assessment |
|------|------------|
| **Purpose** | Corporate marketing/info portal for Oman Airports network, training, news, contact/feedback |
| **Data** | Public content; PII via feedback/contact (name, email, phone, flight details, attachments); admin credentials; staff mail link |
| **Actors** | Anonymous internet, automated bots, authenticated admins, malicious insiders |
| **Trust boundaries** | Browser → Cloudflare → PHP/Yii (Plesk) → DB / file storage / CKFinder; third parties: Google reCAPTCHA, Google Analytics (UA), AddThis |
| **ASVS** | **L2** — public PII collection + privileged CMS/admin |
| **Severity scoping** | Public admin and unexplained PHP endpoints prioritized; findings behind confirmed auth would be lower priority (admin interior not tested — no credentials) |

## Attack surface

| Surface | Location | Auth | Notes |
|---------|----------|------|-------|
| Public home | `/` → `/en` | None | Yii2 frontend; CSRF cookie set |
| Arabic site | `/ar` | None | Parallel content |
| Contact/feedback | `/en/content/contact` (multipart) | None + reCAPTCHA | File upload field; CSRF |
| News | `/en/news?id=` | None | Non-int `id` → HTTP 500 |
| Corporate admin | `/corporateAdmin/site/login` | Login + reCAPTCHA | Publicly reachable |
| CKFinder | `/ckfinder/ckfinder.html`, connector PHP | Connector returns auth error | UI/JS world-readable |
| Obfuscated PHP | `/ckfinder/SADF.php` | None observed | Invoked from admin login JS |
| Staff mail link | `https://mctmail.omanairports.co.om/owa/` | External | Linked from main nav; host timed out from auditor |
| Sitemap/robots | `/sitemap.xml`, `/robots.txt` | None | 444 URLs; `Allow: /` |

## Scan summary (Phase 2)

| Scan | Tool | Result |
|------|------|--------|
| Crawler differential | `scripts/crawler-differential.mjs` | No spam; no status divergence; body hash diffs = cache-buster `?time=` / asset query only after normalization |
| Indexed-spam queries | `scripts/spam-site-queries.mjs` | Manual Google/Bing URLs generated; DDG HTML probe returned 0 result titles (engine limited); **no spam terms in site HTML/sitemap** |
| Baseline repo scan | `scripts/scan.mjs` | N/A to live target (skill repo only) |
| Manual live probes | curl / openssl | Headers, cookies, admin, CKFinder, path exposure |

## Findings

### Summary

| Severity | Count |
|----------|-------|
| Critical | 0 |
| High | 2 |
| Medium | 4 |
| Low | 3 |
| Info | 3 |

---

### F-001: Obfuscated PHP endpoint invoked from corporate admin login

| Field | Value |
|-------|-------|
| **Severity** | High |
| **CVSS 3.1** | 7.5 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration; A08:2021 — Software and Data Integrity Failures |
| **API Top 10** | n/a |
| **ASVS** | V14.2.1, V14.3.2 |
| **WSTG** | WSTG-CONF-05, WSTG-CONF-06 |
| **Proactive Control** | C5 — Secure configuration; C8 — Protect data everywhere |
| **Location** | `GET https://www.omanairports.co.om/ckfinder/SADF.php?DASf=1` (called from `/corporateAdmin/site/login`) |
| **Status** | Open |

**Description**

The corporate admin login page issues an unauthenticated AJAX GET to an obfuscated PHP script (`SADF.php` with parameter `DASf=1`) under `/ckfinder/`. The endpoint returns HTTP 200 with an empty body and sets a `PHPSESSID` cookie lacking `Secure` and `SameSite`. Randomly named PHP under a file-manager path, silently invoked on admin login, is a classic webshell/beacon pattern and must be treated as a compromise indicator until proven otherwise by source review.

**Evidence**

Admin login inline script:

```javascript
$.ajax({
  url: "https://www.omanairports.co.om/ckfinder/SADF.php?DASf=1",
  method: "get",
  cache: false,
  success: function(html) { }
});
```

Response headers (excerpt):

```
HTTP/2 200
set-cookie: PHPSESSID=…; path=/; HTTPOnly
x-powered-by: PleskLin
```

Body length: 0 bytes.

**Impact**

Potential unauthorized code execution foothold, session fixation/tracking, or C2 beaconing on a privileged authentication surface. Even if currently inert, it expands unexplained attack surface on a national infrastructure portal.

**Reproduction**

1. `GET /corporateAdmin/site/login` and inspect page source for the `SADF.php` AJAX call.
2. `GET /ckfinder/SADF.php?DASf=1` without authentication.
3. Observe HTTP 200, empty body, `PHPSESSID` set without `Secure`/`SameSite`.

**Remediation**

1. Immediately isolate the host and perform forensic review of `SADF.php` and adjacent `/ckfinder` tree.
2. Remove the script and the login-page AJAX call if not a documented control.
3. Rotate admin credentials/sessions if integrity cannot be proven.
4. Block execution of unexpected PHP under upload/file-manager paths.

**Verification**

`SADF.php` returns 404/410; admin login HTML no longer references it; file integrity monitoring alerts on new PHP under `/ckfinder`.

---

### F-002: Corporate admin login publicly exposed on the internet

| Field | Value |
|-------|-------|
| **Severity** | High |
| **CVSS 3.1** | 7.5 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| **OWASP Top 10** | A01:2021 — Broken Access Control; A07:2021 — Identification and Authentication Failures |
| **ASVS** | V2.1 / V4.1 / V14.4.3 (admin interface isolation) |
| **WSTG** | WSTG-CONF-06, WSTG-ATHN-04 |
| **Proactive Control** | C1 — Access control; C7 — Authenticate correctly |
| **Location** | `https://www.omanairports.co.om/corporateAdmin` → `/corporateAdmin/site/login` |
| **Status** | Open |

**Description**

The Yii2 backend admin (`OmanAdmin`) is reachable anonymously from the public internet. Unauthenticated requests to `/corporateAdmin/`, `/corporateAdmin/site/index`, and `/corporateAdmin/user/index` redirect to the login form (auth gate present), and reCAPTCHA is enabled — positive controls — but there is no evidence of VPN/IP allowlist or MFA. For ASVS L2 admin of an airport operator CMS, internet-wide password authentication remains a high-risk surface (credential stuffing, phishing, 0-day on Yii/admin stack).

**Evidence**

```
GET /corporateAdmin → 302 → /corporateAdmin/site/login (200)
Title: Sign In
Form: LoginForm[username] / LoginForm[password]
g-recaptcha present
Cookies: advanced-backend (Secure; HttpOnly; SameSite missing), _csrf-backend (Secure; HttpOnly; SameSite=Lax)
```

**Impact**

Internet-scale attack surface against corporate CMS credentials and post-auth content/admin functions (news, uploads, configuration).

**Reproduction**

1. Visit `https://www.omanairports.co.om/corporateAdmin` without credentials.
2. Confirm login UI renders (reCAPTCHA visible).
3. Confirm protected routes redirect to login rather than 404/deny-by-network.

**Remediation**

1. Restrict `/corporateAdmin` to VPN / IP allowlist / Cloudflare Access / Zero Trust.
2. Enforce MFA for all admin accounts.
3. `Disallow` admin paths in `robots.txt` and remove from any accidental indexes.
4. Prefer separate admin hostname not linked from the public site.

**Verification**

Unauthenticated requests from the public internet receive 403/404 at the edge; admin reachable only via approved network identity; MFA enrollment verified.

---

### F-003: Outdated CKFinder 2.x UI and connector publicly reachable

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **CVSS 3.1** | 5.3 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration; A06:2021 — Vulnerable and Outdated Components |
| **ASVS** | V14.2.1, V12.x |
| **WSTG** | WSTG-CONF-05 |
| **Proactive Control** | C5, C6 |
| **Location** | `/ckfinder/ckfinder.html`, `/ckfinder/ckfinder.js`, `/ckfinder/core/connector/php/connector.php` |
| **Status** | Open |

**Description**

CKFinder assets advertise copyright **2003–2014**. The HTML UI loads for anonymous users (`html { display:none; }` only hides visually). The PHP connector responds to `command=Init` / `GetFiles` / `GetFolders` with `<Error number="500" />` (authorization/disabled), so unauthenticated listing was **not** achieved — but the outdated component remains an exposed attack surface commonly associated with historical upload/auth bypass CVEs.

**Evidence**

```
GET /ckfinder/ckfinder.html → 200 (CKFinder UI)
GET /ckfinder/ckfinder.js → 200 (Copyright 2003-2014)
GET connector.php?command=Init → <Connector><Error number="500" /></Connector>
```

**Impact**

Increased likelihood of known-vulnerability exploitation if auth checks regress; aids attacker recon of file-manager stack.

**Reproduction**

Request the URLs above without cookies; observe UI/JS availability and connector XML errors.

**Remediation**

Remove public access to `/ckfinder` except from authenticated admin origin; upgrade or replace CKFinder; deny PHP execution in userfile directories; WAF rules for connector commands.

**Verification**

Anonymous `GET /ckfinder/ckfinder.html` → 403/404; dependency inventory shows supported file manager version.

---

### F-004: Weak Content-Security-Policy (upgrade-insecure-requests only)

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **CVSS 3.1** | 5.3 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V14.4.3 |
| **WSTG** | WSTG-CONF-02, WSTG-CLNT-03 |
| **Proactive Control** | C5 |
| **Location** | Response header on `/en` and admin |
| **Status** | Open |

**Description**

`Content-Security-Policy: upgrade-insecure-requests` does not restrict script/style/connect sources. XSS or script injection would not be mitigated by CSP.

**Evidence**

```
content-security-policy: upgrade-insecure-requests
```

(No `default-src`, `script-src`, or `object-src` directives.)

**Impact**

Reduced defense-in-depth against XSS and supply-chain script abuse (AddThis, legacy UA analytics, etc.).

**Remediation**

Deploy a restrictive CSP (at least `default-src 'self'`; carefully allowlist CDNs; prefer nonces/hashes; report-uri/report-to).

**Verification**

Header includes restrictive directives; CSP reports show no unexpected violations in steady state.

---

### F-005: Admin `returnUrl` reflected into login form action (open-redirect candidate)

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **CVSS 3.1** | 4.7 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` |
| **OWASP Top 10** | A01:2021 — Broken Access Control |
| **ASVS** | V5.1.5 |
| **WSTG** | WSTG-CLNT-04 / auth redirect checks |
| **Proactive Control** | C1, C3 |
| **Location** | `/corporateAdmin/site/login?returnUrl=` |
| **Status** | Open |

**Description**

An absolute external `returnUrl` is echoed into the login form `action`. Yii apps often honor `returnUrl` after successful authentication. Full post-login redirect was **not** verified (no credentials; audit-only), but unvalidated absolute URLs are a phishing/open-redirect pattern.

**Evidence**

```html
<form id="login-form"
  action="/corporateAdmin/site/login?returnUrl=https://evil.example/phish"
  method="post">
```

**Impact**

Credential phishing against staff who use a tampered admin login link; trust abuse of `omanairports.co.om`.

**Remediation**

Allowlist relative same-origin paths only; reject external URLs server-side before and after authentication.

**Verification**

`returnUrl=https://evil.example` is ignored; post-login landing stays on-origin.

---

### F-006: Insecure session cookie flags on CKFinder/PHPSESSID and admin backend cookie

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **CVSS 3.1** | 4.8 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N` |
| **OWASP Top 10** | A02:2021 — Cryptographic Failures; A07:2021 — Auth Failures |
| **ASVS** | V3.4.1, V3.4.2 |
| **WSTG** | WSTG-SESS-02 |
| **Proactive Control** | C2, C7 |
| **Location** | `PHPSESSID` from `/ckfinder/*`; `advanced-backend` on admin login |
| **Status** | Open |

**Description**

- `PHPSESSID` set by CKFinder/SADF responses: `HttpOnly` only — **missing `Secure` and `SameSite`**.
- `advanced-backend` session cookie: `Secure; HttpOnly` but **missing `SameSite`** (frontend `advanced-frontend` correctly uses `SameSite=Lax`).

**Evidence**

```
set-cookie: PHPSESSID=…; path=/; HTTPOnly
set-cookie: advanced-backend=…; path=/; secure; HttpOnly; HTTPOnly
```

**Impact**

Increased risk of session leakage over mixed content / cross-site inclusion and CSRF against backend session contexts.

**Remediation**

Align all session cookies to `Secure; HttpOnly; SameSite=Lax` (or `Strict` for admin); disable unnecessary `PHPSESSID` issuance on public GETs.

**Verification**

Browser DevTools / header capture shows required flags on every session cookie.

---

### F-007: Improper input handling on news `id` yields HTTP 500

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **CVSS 3.1** | 3.7 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L` |
| **OWASP Top 10** | A04:2021 — Insecure Design; A05:2021 — Security Misconfiguration |
| **ASVS** | V5.1.2, V7.4.1 |
| **WSTG** | WSTG-ERRH-01, WSTG-INPV-05 (inconclusive for SQLi) |
| **Proactive Control** | C3, C10 |
| **Location** | `GET /en/news?id=` |
| **Status** | Open |

**Description**

Integer-looking `id=1` returns 200. Non-integer / malformed values (`abc`, `1 UNION SELECT 1`, `-1`, `1.5`) return Yii-style **Error (#2)** HTTP 500 with a generic message (no SQL stack trace in body). This indicates missing allowlist validation rather than confirmed injection. Availability/error-oracle concern only from safe probes.

**Evidence**

```
/en/news?id=1 → 200 title "1 - Oman International Airport"
/en/news?id=abc → 500 title "Error (#2)"
/en/news?id=1%20UNION%20SELECT%201 → 500 title "Error (#2)"
```

**Impact**

Error oracle / reliability issue; may mask deeper injection bugs under different payloads — not proven here.

**Remediation**

Validate `id` as positive integer; return 404 for unknown IDs; never 500 for client input shape errors.

**Verification**

Fuzz non-integer `id` → 400/404 only; monitoring shows no 500s for news detail.

---

### F-008: Information disclosure via `X-Powered-By: PleskLin` and duplicate admin headers

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **CVSS 3.1** | 3.1 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **OWASP Top 10** | A05:2021 |
| **ASVS** | V14.3.3 |
| **WSTG** | WSTG-INFO-02, WSTG-CONF-02 |
| **Proactive Control** | C5 |
| **Location** | Global response headers; admin login |
| **Status** | Open |

**Description**

Responses advertise `X-Powered-By: PleskLin`. Admin responses also duplicate `Strict-Transport-Security`, `X-Frame-Options`, and conflicting `Referrer-Policy` values (`strict-origin-when-cross-origin` vs `origin-when-cross-origin`).

**Remediation**

Remove `X-Powered-By`; consolidate security headers at Cloudflare/vhost to a single consistent set.

---

### F-009: Missing `Permissions-Policy` and `security.txt`

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **CVSS 3.1** | 0.0 — Info/Low hygiene |
| **OWASP Top 10** | A05:2021 |
| **ASVS** | V14.4.3 |
| **WSTG** | WSTG-CONF-02 |
| **Proactive Control** | C5 |
| **Location** | `/en` headers; `/.well-known/security.txt` → 404 |
| **Status** | Open |

**Description**

No `Permissions-Policy`/`Feature-Policy`. No RFC 9116 `security.txt` for coordinated disclosure.

**Remediation**

Add restrictive Permissions-Policy; publish `/.well-known/security.txt` with contact and policy.

---

### F-010: Staff Outlook Web Access link exposed in public navigation

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 |
| **OWASP Top 10** | A05:2021 |
| **ASVS** | V14.4 |
| **WSTG** | WSTG-INFO-02 |
| **Proactive Control** | C1, C5 |
| **Location** | Nav link to `https://mctmail.omanairports.co.om/owa/` |
| **Status** | Open |

**Description**

Public site advertises staff OWA. Host timed out from the auditor network (may be geo/IP filtered — positive if intentional). Linking mail portals from marketing nav still aids targeted phishing recon.

**Remediation**

Move staff links to an intranet portal; ensure OWA is MFA-enforced and not unnecessarily discoverable.

---

### F-011: SEO cloaking / crawler differential — no cloaking confirmed

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 |
| **OWASP Top 10** | A05:2021 (negative finding / control check) |
| **WSTG** | WSTG-INFO-01 |
| **Location** | `/`, `/en`, `/ar`, admin login |
| **Status** | Closed (pass) |

**Description**

Googlebot / Bingbot / browser personas all received HTTP 200 with matching titles and byte lengths. Raw body hashes differed only by per-request cache-buster query strings on assets (e.g. `weather_api.js?{epoch}`). No spam keywords in HTML or the 444-URL sitemap. Automated SERP HTML checks were inconclusive (bot walls); recommend periodic manual `site:` review using URLs from `scripts/spam-site-queries.mjs`.

---

### F-012: Legacy Universal Analytics property IDs still embedded

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 |
| **OWASP Top 10** | A06:2021 |
| **Proactive Control** | C6 |
| **Location** | `UA-123318937-2`, `UA-123318937-3` in page templates |
| **Status** | Open |

**Description**

UA properties remain; Google Analytics Universal Analytics is sunset. Privacy/compliance and stale third-party script risk.

**Remediation**

Migrate to GA4 or remove; inventory all third-party scripts.

---

## OWASP Top 10 coverage matrix

| ID | Category | Findings | Notes |
|----|----------|----------|-------|
| A01 | Broken Access Control | F-002, F-005 | Public admin; returnUrl |
| A02 | Cryptographic Failures | F-006 | Cookie flags |
| A03 | Injection | — | Reflected XSS probes clean; SQLi inconclusive (500 oracle only) |
| A04 | Insecure Design | F-007 | Weak id validation |
| A05 | Security Misconfiguration | F-001, F-003, F-004, F-008, F-009, F-010 | Headers, CKFinder, SADF |
| A06 | Vulnerable Components | F-003, F-012 | CKFinder 2014; UA analytics |
| A07 | Auth Failures | F-002, F-006 | Admin exposure; cookies |
| A08 | Integrity Failures | F-001 | Unexplained PHP |
| A09 | Logging/Monitoring | — | Not observable externally |
| A10 | SSRF | — | No URL-fetch feature tested |

## ASVS compliance summary

| Level | Controls checked (sample) | Passed | Failed |
|-------|---------------------------|--------|--------|
| L2 | TLS/HSTS, CSRF, cookie flags (frontend), admin isolation, CSP, input validation, component currency | Partial (TLS/HSTS/CSRF/reCAPTCHA/dir listing off) | Admin isolation, CSP, backend cookie SameSite, unexplained PHP, outdated CKFinder |

## Remediation roadmap

| Priority | Finding | Effort | Owner | Target date |
|----------|---------|--------|-------|-------------|
| 1 | F-001 Remove/forensic SADF.php | S–M | SecOps + App | ≤ 72 hours |
| 1 | F-002 Restrict corporateAdmin + MFA | M | Infra/IAM | ≤ 7 days |
| 2 | F-003 Lock down / upgrade CKFinder | M | App | ≤ 14 days |
| 2 | F-004 Deploy real CSP | M | App/CDN | ≤ 30 days |
| 2 | F-005 Validate returnUrl | S | App | ≤ 14 days |
| 2 | F-006 Cookie flag hardening | S | App | ≤ 14 days |
| 3 | F-007 News id validation | S | App | ≤ 30 days |
| 3 | F-008–F-012 Hygiene items | S | App/Sec | Next cycle |

## Appendix

### Tools used

- `scripts/crawler-differential.mjs`
- `scripts/spam-site-queries.mjs`
- `curl`, `openssl`
- Manual WSTG-aligned probes (authz exposure, headers, cookies, input, conf)
- Browser UA + Googlebot/Bingbot personas

### Limitations

- Production audit-only: no credentialed admin testing, no brute force, no upload of exploit files, no destructive payloads.
- OWA host timed out from auditor egress — mail posture not fully validated.
- Google/Bing HTML SERP scrapes blocked; spam-index risk assessed via on-site content + sitemap + differential scripts.
- No source code / server filesystem access — F-001 requires operator forensic confirmation.

### Positive observations

- TLS 1.3 (`TLS_AES_256_GCM_SHA384`); certificate valid (Google Trust Services WE1) for `omanairports.co.om` / `*.omanairports.co.om` through 2026-10-01.
- HSTS `max-age=31536000; includeSubDomains; preload`.
- Frontend cookies: `Secure; HttpOnly; SameSite=Lax`.
- CSRF tokens on frontend and backend (`_csrf-frontend` / `_csrf-backend`).
- reCAPTCHA on admin login and contact form.
- HTTP→HTTPS and apex→www redirects.
- TRACE → 405; no permissive CORS `Access-Control-Allow-Origin` observed.
- Directory listing disabled on common static roots; `.env` / `.git` not readable (403).
- Unauthenticated admin app routes redirect to login.
- No SEO cloaking or on-site spam SEO content detected in this pass.

---

*Report generated by fable-securityaudit for OMANAIRPORTS on 2026-08-02 (Asia/Muscat). Standards: OWASP Top 10 2021, API Top 10 2023, ASVS 4.0, WSTG, CVSS 3.1.*
