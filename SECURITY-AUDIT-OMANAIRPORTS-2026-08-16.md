# Security Audit Report — OMANAIRPORTS

| Field | Value |
|-------|-------|
| **Project** | OMANAIRPORTS (Oman Airports corporate portal) |
| **Airport label** | OMANAIRPORTS |
| **Auditor** | fable-securityaudit |
| **Date** | 2026-08-16 (Asia/Muscat) |
| **Prior audit** | 2026-08-09 (`SECURITY-AUDIT-OMANAIRPORTS-2026-08-09.md`) |
| **Scope** | Live production audit-only: `https://www.omanairports.co.om` (+ `/en`, `/ar`, `/corporateAdmin` exposure) |
| **ASVS Level** | L2 (public corporate portal with PII-capable feedback forms + privileged admin) |
| **Detected stacks** | PHP / Yii2 Advanced (frontend + backend), CKFinder 2.4.1, Cloudflare, Plesk |
| **Dynamic testing** | Performed (non-destructive WSTG subset on production) |

## Executive summary

Oman Airports’ public corporate site remains reachable and serves bilingual (`/en`, `/ar`) Yii2 content behind Cloudflare with solid transport basics (TLS 1.3, HSTS `max-age=31536000`, Secure/HttpOnly frontend cookies with `SameSite=Lax`). CSRF tokens and reCAPTCHA remain on the corporate admin login and public contact/feedback form. Sensitive path probes (`.env`, `.git`, `phpinfo.php`) return 403; TRACE returns 405; empty admin POST without CSRF returns 400.

**Delta since 2026-08-09:** no material remediation of the remaining High. The prior High for obfuscated `/ckfinder/SADF.php` remains **mitigated on the public surface** (no login reference; anonymous GET still **HTTP 403**). CKFinder is more precisely fingerprinted as **version 2.4.1** (still 2014-era). `PHPSESSID` without `Secure`/`SameSite` is still issued by CKFinder PHP endpoints. `/vendor/` now returns Cloudflare **502** (previously reported as not readable / 403). SEO cloaking was **not** confirmed after CSRF normalization; no spam terms in HTML or the 444-URL sitemap.

However, the **corporate admin login remains internet-exposed** at `/corporateAdmin/site/login` (OmanAdmin), outdated CKFinder 2.x remains publicly reachable, Content-Security-Policy is still non-restrictive (`upgrade-insecure-requests` only), and admin/`PHPSESSID` cookie flags remain incomplete.

**Verdict: NO-GO** for a hardened ASVS L2 production posture for a national airport operator portal, until the remaining High admin-exposure finding is remediated or strongly mitigated (VPN / Zero Trust / MFA).

## Verdict

| | |
|---|---|
| **Production readiness** | **NO-GO** |
| **Rationale** | One open High finding (public corporate admin authentication) without VPN/IP allowlist/MFA evidence for ASVS L2. Medium issues (CKFinder 2.4.1, weak CSP, open-redirect candidate, incomplete session cookie flags) increase exploitability. Prior High SADF beacon remains mitigated on the public surface but should still be forensically closed by operators. |
| **Blockers (must fix before GO)** | F-001 |
| **Recommended fix timeline** | High: ≤ 7 days; Medium: ≤ 30 days; Low/Info: next hardening cycle |

### Go / no-go rubric applied

- [x] No open Critical findings
- [ ] No open High findings (or all mitigated with fix date ≤ 14 days for CONDITIONAL GO) — **failed** (F-001)
- [ ] ASVS L2 controls verified — **gaps** on admin exposure, CSP, backend/PHPSESSID cookie flags, outdated file manager
- [x] Dynamic testing performed or limitation documented

## Changes since 2026-08-09

| Prior ID | Topic | 2026-08-16 status |
|----------|-------|-------------------|
| F-001 | Public `/corporateAdmin` login | **Still open** |
| F-002 | CKFinder 2.x public | **Still open** — version string confirmed `CKFinder.version='2.4.1'` |
| F-003 | Weak CSP | **Still open** |
| F-004 | `returnUrl` open-redirect candidate | **Still open** |
| F-005 | Session cookie flags | **Still open** — `PHPSESSID` + `advanced-backend` |
| F-006–F-008 | News 500, PleskLin, Permissions-Policy/security.txt | **Still open** |
| F-009 | SADF.php prior High | **Still mitigated (public)** — HTTP 403; no login reference |
| F-010–F-012 | OWA link, SEO pass, UA analytics | Re-verified; SEO still pass |
| — | `/vendor/` | **Changed observation** — Cloudflare HTTP 502 (was previously noted as not readable/403) |

## Threat model summary

| Item | Assessment |
|------|------------|
| **Purpose** | Corporate marketing/info portal for Oman Airports network, training, news, contact/feedback |
| **Data** | Public content; PII via feedback/contact (name, email, phone, flight details, attachments); admin credentials; staff mail link |
| **Actors** | Anonymous internet, automated bots, authenticated admins, malicious insiders |
| **Trust boundaries** | Browser → Cloudflare → PHP/Yii (Plesk) → DB / file storage / CKFinder; third parties: Google reCAPTCHA, Google Analytics (UA), Twitter widgets |
| **ASVS** | **L2** — public PII collection + privileged CMS/admin |
| **Severity scoping** | Public admin and outdated file-manager surfaces prioritized; admin interior not tested (no credentials) |

## Attack surface

| Surface | Location | Auth | Notes |
|---------|----------|------|-------|
| Public home | `/` → `/en` | None | Yii2 frontend; CSRF cookie set |
| Arabic site | `/ar` | None | Parallel content |
| Contact/feedback | `/en/content/contact` (multipart) | None + reCAPTCHA | File upload field; CSRF |
| News | `/en/news?id=` | None | Non-int `id` → HTTP 500 |
| Corporate admin | `/corporateAdmin/site/login` | Login + reCAPTCHA | Publicly reachable (OmanAdmin) |
| CKFinder | `/ckfinder/ckfinder.html`, connector PHP | Connector returns auth/error XML | UI/JS world-readable; **v2.4.1** / license 2.3 |
| Former obfuscated PHP | `/ckfinder/SADF.php` | Blocked (403) | No longer called from login HTML |
| Staff mail link | `https://mctmail.omanairports.co.om/owa/` | External | Linked from main nav; host timed out from auditor |
| Sitemap/robots | `/sitemap.xml`, `/robots.txt` | None | 444 URLs; Disallow includes `/ckfinder/`, `/corporateAdmin/`, `/vendor/` |

## Scan summary (Phase 2)

| Scan | Tool | Result |
|------|------|--------|
| Crawler differential | `scripts/crawler-differential.mjs` | No spam; no status divergence on primary URLs; raw CONTENT_DIVERGENCE false positives — **normalized bodies equal** after CSRF/token stripping for `/en` and `/ar` |
| Indexed-spam queries | `scripts/spam-site-queries.mjs` | Manual Google/Bing URLs generated; DDG HTML probe returned 0 result titles; **no spam terms in site HTML/sitemap** |
| Baseline repo scan | `scripts/scan.mjs` | N/A to live target (skill repo only; self-hits in scanner patterns) |
| Manual live probes | curl / openssl / Python normalize | Headers, cookies, admin, CKFinder, path exposure, TLS |

## Findings

### Summary

| Severity | Count |
|----------|-------|
| Critical | 0 |
| High | 1 |
| Medium | 4 |
| Low | 3 |
| Info | 4 |

---

### F-001: Corporate admin login publicly exposed on the internet

| Field | Value |
|-------|-------|
| **Severity** | High |
| **CVSS 3.1** | 7.5 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| **OWASP Top 10** | A01:2021 — Broken Access Control; A07:2021 — Identification and Authentication Failures |
| **API Top 10** | n/a |
| **ASVS** | V2.1 / V4.1 / V14.4.3 (admin interface isolation) |
| **WSTG** | WSTG-CONF-06, WSTG-ATHN-04 |
| **Proactive Control** | C1 — Access control; C7 — Authenticate correctly |
| **Location** | `https://www.omanairports.co.om/corporateAdmin` → `/corporateAdmin/site/login` |
| **Status** | Open |

**Description**

The Yii2 backend admin (`OmanAdmin`) is reachable anonymously from the public internet. Unauthenticated requests to `/corporateAdmin/`, `/corporateAdmin/site/index`, and `/corporateAdmin/user` redirect to the login form (auth gate present), and reCAPTCHA is enabled — positive controls — but there is no evidence of VPN/IP allowlist or MFA. For ASVS L2 admin of an airport operator CMS, internet-wide password authentication remains a high-risk surface (credential stuffing, phishing, 0-day on Yii/admin stack).

**Evidence**

```
GET /corporateAdmin → 302 → /corporateAdmin/site/login (200)
Title: Sign In
Branding: OmanAdmin
Form: LoginForm[username] / LoginForm[password]
g-recaptcha present (sitekey 6Leez5wU…)
Cookies: advanced-backend (Secure; HttpOnly; SameSite missing on login 200),
         _csrf-backend (Secure; HttpOnly; SameSite=Lax)
Empty POST without CSRF → HTTP 400
robots.txt Disallow: /corporateAdmin/ (crawl hygiene only — not access control)
```

**Impact**

Internet-scale attack surface against corporate CMS credentials and post-auth content/admin functions (news, uploads, configuration).

**Reproduction**

1. Visit `https://www.omanairports.co.om/corporateAdmin` without credentials.
2. Confirm login UI renders (reCAPTCHA visible).
3. Confirm protected routes redirect to login rather than 403/deny-by-network.

**Remediation**

1. Restrict `/corporateAdmin` to VPN / IP allowlist / Cloudflare Access / Zero Trust.
2. Enforce MFA for all admin accounts.
3. Prefer separate admin hostname not linked from the public site.
4. Keep `robots.txt` Disallow as defense-in-depth only.

**Verification**

Unauthenticated requests from the public internet receive 403/404 at the edge; admin reachable only via approved network identity; MFA enrollment verified.

---

### F-002: Outdated CKFinder 2.x UI and connector publicly reachable

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **CVSS 3.1** | 5.3 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration; A06:2021 — Vulnerable and Outdated Components |
| **ASVS** | V14.2.1, V12.x |
| **WSTG** | WSTG-CONF-05 |
| **Proactive Control** | C5, C6 |
| **Location** | `/ckfinder/ckfinder.html`, `/ckfinder/ckfinder.js`, `/ckfinder/core/connector/php/connector.php`, `/ckfinder/license.txt` |
| **Status** | Open |

**Description**

CKFinder JavaScript advertises **`CKFinder.version='2.4.1'`** (revision 2679) with copyright **2003–2014**; `license.txt` identifies **CKFinder License Agreement Version 2.3 (April 2013)**. The HTML UI loads for anonymous users (`html { display:none; }` only hides visually). The PHP connector responds to `command=Init` with `<Error number="500" />` (authorization/disabled), so unauthenticated listing was **not** achieved — but the outdated component remains an exposed attack surface commonly associated with historical upload/auth bypass CVEs. `/ckfinder/config.php` returns HTTP 500 and sets weak `PHPSESSID`.

**Evidence**

```
GET /ckfinder/ckfinder.html → 200 (CKFinder UI)
GET /ckfinder/ckfinder.js → 200; CKFinder.version='2.4.1'
GET /ckfinder/license.txt → CKFinder License 2.3 (2007-2014)
GET connector.php?command=Init → <Connector><Error number="500" /></Connector>
GET /ckfinder/config.php → 500 + Set-Cookie: PHPSESSID (HttpOnly only)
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

### F-003: Weak Content-Security-Policy (upgrade-insecure-requests only)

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

Reduced defense-in-depth against XSS and supply-chain script abuse (legacy UA analytics, third-party widgets, etc.).

**Remediation**

Deploy a restrictive CSP (at least `default-src 'self'`; carefully allowlist CDNs; prefer nonces/hashes; report-uri/report-to).

**Verification**

Header includes restrictive directives; CSP reports show no unexpected violations in steady state.

---

### F-004: Admin `returnUrl` reflected into login form action (open-redirect candidate)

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

An absolute external `returnUrl` (and protocol-relative `//evil.example/...`) is echoed into the login form `action`. Yii apps often honor `returnUrl` after successful authentication. Full post-login redirect was **not** verified (no credentials; audit-only), but unvalidated absolute URLs are a phishing/open-redirect pattern.

**Evidence**

```html
<form id="login-form"
  action="/corporateAdmin/site/login?returnUrl=https://evil.example/"
  method="post">
```

Also observed with `returnUrl=//evil.example/`.

**Impact**

Credential phishing against staff who use a tampered admin login link; trust abuse of `omanairports.co.om`.

**Remediation**

Allowlist relative same-origin paths only; reject external URLs server-side before and after authentication.

**Verification**

`returnUrl=https://evil.example` is ignored; post-login landing stays on-origin.

---

### F-005: Insecure session cookie flags on CKFinder/PHPSESSID and admin backend cookie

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

- `PHPSESSID` set by CKFinder connector/`config.php` responses: `HttpOnly` only — **missing `Secure` and `SameSite`**.
- `advanced-backend` session cookie on login `200`: `Secure; HttpOnly` but **missing `SameSite`** (frontend `advanced-frontend` correctly uses `SameSite=Lax`; some admin `302` responses inconsistently include `SameSite=Lax`).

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

### F-006: Improper input handling on news `id` yields HTTP 500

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

Non-integer / malformed values (`abc`) return Yii-style **Error (#2)** HTTP 500 with a generic message (no SQL stack trace in body). This indicates missing allowlist validation rather than confirmed injection. Availability/error-oracle concern only from safe probes.

**Evidence**

```
/en/news → 200
/en/news?id=abc → 500 title "Error (#2)"
```

**Impact**

Error oracle / reliability issue; may mask deeper injection bugs under different payloads — not proven here.

**Remediation**

Validate `id` as positive integer; return 404 for unknown IDs; never 500 for client input shape errors.

**Verification**

Fuzz non-integer `id` → 400/404 only; monitoring shows no 500s for news detail.

---

### F-007: Information disclosure via `X-Powered-By: PleskLin` and duplicate admin headers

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

Responses advertise `X-Powered-By: PleskLin`. Admin responses duplicate `X-Frame-Options` (`SAMEORIGIN, SAMEORIGIN`). HSTS is present as `max-age=31536000` only (no `includeSubDomains` / `preload` observed in this pass). `/vendor/` returned Cloudflare **502** (opaque edge error; still not a directory listing).

**Remediation**

Remove `X-Powered-By`; consolidate security headers at Cloudflare/vhost to a single consistent set; consider HSTS preload readiness if policy allows; ensure `/vendor/` returns 403/404 consistently rather than 502.

---

### F-008: Missing `Permissions-Policy` and `security.txt`

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **CVSS 3.1** | 0.0 — Info/Low hygiene |
| **OWASP Top 10** | A05:2021 |
| **ASVS** | V14.4.3 |
| **WSTG** | WSTG-CONF-02 |
| **Proactive Control** | C5 |
| **Location** | `/en` headers; `/.well-known/security.txt` |
| **Status** | Open |

**Description**

No `Permissions-Policy`/`Feature-Policy`. Requests to `/.well-known/security.txt` and `/security.txt` did not return a valid RFC 9116 text document (Cloudflare interstitial HTML observed) — effectively missing coordinated-disclosure contact metadata.

**Remediation**

Add restrictive Permissions-Policy; publish `/.well-known/security.txt` with contact and policy (ensure it bypasses challenge pages for standard clients).

---

### F-009: Prior High — obfuscated `/ckfinder/SADF.php` admin login beacon (mitigated)

| Field | Value |
|-------|-------|
| **Severity** | Info (was High on 2026-08-02) |
| **CVSS 3.1** | 0.0 (current public surface) — prior score 7.5 |
| **OWASP Top 10** | A05:2021; A08:2021 (historical) |
| **ASVS** | V14.2.1, V14.3.2 |
| **WSTG** | WSTG-CONF-05, WSTG-CONF-06 |
| **Proactive Control** | C5, C8 |
| **Location** | `/ckfinder/SADF.php?DASf=1` (formerly called from `/corporateAdmin/site/login`) |
| **Status** | Mitigated (public) — forensic closure pending operator confirmation |

**Description**

On 2026-08-02 the admin login issued an unauthenticated AJAX GET to `/ckfinder/SADF.php?DASf=1`, which returned HTTP 200 with an empty body. On 2026-08-09 and again on **2026-08-16**:

- Admin login HTML contains **no** `SADF` / `ckfinder` references.
- `GET /ckfinder/SADF.php` and `?DASf=1` return **HTTP 403 Forbidden**.

Treat as a positive remediation signal that remains stable, but operators should still confirm host-level removal, integrity of the `/ckfinder` tree, and that admin credential/session rotation was performed if compromise was suspected.

**Evidence**

```
rg SADF admin-login.html → no matches
GET /ckfinder/SADF.php?DASf=1 → HTTP/2 403 (795 bytes)
```

**Remediation (remaining)**

Confirm file deletion / WAF block ownership; review web logs around the prior endpoint; keep FIM on `/ckfinder`.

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
| **Location** | `/en`, `/ar`, `/corporateAdmin/site/login` |
| **Status** | Closed (pass) |

**Description**

Googlebot / Bingbot / browser personas received HTTP 200 with matching titles and byte lengths on primary language URLs. Script-reported `CONTENT_DIVERGENCE` findings are **false positives**: after normalizing CSRF tokens / dynamic values, browser vs Googlebot bodies for `/en` and `/ar` are **byte-identical**. Intermittent Cloudflare “One moment, please…” challenges were observed on some admin fetches and are not SEO cloaking. No spam keywords in HTML or the 444-URL sitemap. Automated SERP HTML checks were inconclusive (engine limited); recommend periodic manual `site:` review using URLs from `scripts/spam-site-queries.mjs`.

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

UA properties remain (`UA-123318937-2` on home; both `-2` and `-3` on contact). Google Analytics Universal Analytics is sunset. Privacy/compliance and stale third-party script risk.

**Remediation**

Migrate to GA4 or remove; inventory all third-party scripts.

---

## OWASP Top 10 coverage matrix

| ID | Category | Findings | Notes |
|----|----------|----------|-------|
| A01 | Broken Access Control | F-001, F-004 | Public admin; returnUrl |
| A02 | Cryptographic Failures | F-005 | Cookie flags |
| A03 | Injection | — | Safe probes only; SQLi inconclusive (500 oracle only) |
| A04 | Insecure Design | F-006 | Weak id validation |
| A05 | Security Misconfiguration | F-002, F-003, F-007, F-008, F-009, F-010 | Headers, CKFinder, prior SADF |
| A06 | Vulnerable Components | F-002, F-012 | CKFinder 2.4.1; UA analytics |
| A07 | Auth Failures | F-001, F-005 | Admin exposure; cookies |
| A08 | Integrity Failures | F-009 | Prior unexplained PHP (mitigated publicly) |
| A09 | Logging/Monitoring | — | Not observable externally |
| A10 | SSRF | — | No URL-fetch feature tested |

## ASVS compliance summary

| Level | Controls checked (sample) | Passed | Failed |
|-------|---------------------------|--------|--------|
| L2 | TLS/HSTS, CSRF, cookie flags (frontend), admin isolation, CSP, input validation, component currency | Partial (TLS/HSTS/CSRF/reCAPTCHA/dir listing off; SADF public call removed) | Admin isolation, CSP, backend/PHPSESSID cookie flags, outdated CKFinder |

## Remediation roadmap

| Priority | Finding | Effort | Owner | Target date |
|----------|---------|--------|-------|-------------|
| 1 | F-001 Restrict corporateAdmin + MFA | M | Infra/IAM | ≤ 7 days |
| 1 | F-009 Forensic close prior SADF.php | S–M | SecOps | ≤ 7 days |
| 2 | F-002 Lock down / upgrade CKFinder | M | App | ≤ 14 days |
| 2 | F-003 Deploy real CSP | M | App/CDN | ≤ 30 days |
| 2 | F-004 Validate returnUrl | S | App | ≤ 14 days |
| 2 | F-005 Cookie flag hardening | S | App | ≤ 14 days |
| 3 | F-006 News id validation | S | App | ≤ 30 days |
| 3 | F-007–F-008, F-010, F-012 Hygiene items | S | App/Sec | Next cycle |

## Appendix

### Tools used

- `scripts/crawler-differential.mjs`
- `scripts/spam-site-queries.mjs`
- `scripts/scan.mjs` (repo baseline only)
- `curl`, `openssl`, Python normalization helper
- Manual WSTG-aligned probes (authz exposure, headers, cookies, input, conf)
- Browser UA + Googlebot/Bingbot personas

### Limitations

- Production audit-only: no credentialed admin testing, no brute force / credential guessing, no upload of exploit files, no destructive payloads.
- OWA host timed out from auditor egress — mail posture not fully validated.
- Google/Bing HTML SERP scrapes limited; spam-index risk assessed via on-site content + sitemap + differential scripts.
- No source code / server filesystem access — F-009 forensic closure requires operator confirmation.
- Contact form file-upload server-side validation not exercised (reCAPTCHA present; accept list observed client-side only).

### Positive observations

- TLS 1.3 (`TLS_AES_256_GCM_SHA384`); certificate valid (Google Trust Services WE1) for `omanairports.co.om` through 2026-10-01.
- HSTS `max-age=31536000`.
- Frontend cookies: `Secure; HttpOnly; SameSite=Lax`.
- CSRF tokens on frontend and backend (`_csrf-frontend` / `_csrf-backend`); empty admin POST without session cookie → HTTP 400 (CSRF enforcement signal).
- reCAPTCHA on admin login and contact form.
- HTTP→HTTPS and apex→www redirects.
- TRACE → 405; no permissive CORS `Access-Control-Allow-Origin` observed.
- Directory listing disabled on common static roots; `.env` / `.git` / `phpinfo.php` return 403.
- Unauthenticated admin app routes redirect to login; `gii`/`debug` → 404.
- `robots.txt` Disallow for `/ckfinder/`, `/corporateAdmin/`, `/vendor/`.
- Prior SADF.php admin-login beacon no longer present on the public login page; endpoint denied with 403 (stable since 2026-08-09).
- No SEO cloaking or on-site spam SEO content detected in this pass.

---

*Report generated by fable-securityaudit for OMANAIRPORTS on 2026-08-16 (Asia/Muscat). Standards: OWASP Top 10 2021, API Top 10 2023, ASVS 4.0, WSTG, CVSS 3.1.*
