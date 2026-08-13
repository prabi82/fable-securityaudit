# Security Audit Report — SUHAR

| Field | Value |
|-------|-------|
| **Project** | SUHAR (Sohar Airport public portal) |
| **Airport label** | SUHAR |
| **Auditor** | fable-securityaudit |
| **Date** | 2026-08-13 (Asia/Muscat) |
| **Scope** | Live production audit-only: `https://www.suharairport.co.om` (+ `/en`, `/ar`, public `/soharAdmin` exposure only — no credential guessing) |
| **ASVS Level** | L2 (public airport portal with privileged Yii2 admin CMS) |
| **Detected stacks** | PHP / Yii2 Advanced (frontend + backend), Cloudflare, PleskLin origin |
| **Dynamic testing** | Performed (non-destructive WSTG subset on production) |
| **Prior audit** | 2026-08-06 (CONDITIONAL GO) |

## Executive summary

Sohar Airport’s public site remains reachable and serves bilingual content (`/` → `/en`, `/ar`) from a **Yii2 Advanced** application behind **Cloudflare**, with origin signals of **Plesk** (`X-Powered-By: PleskLin`). Transport hygiene is generally solid: **TLS 1.3**, **HSTS** (`max-age=31536000`), frontend CSRF cookies marked **Secure; HttpOnly; SameSite=Lax**, and a baseline set of browser hardening headers. Live HTML across browser and crawler personas showed **no gambling/SEO spam brands**. Normalized Googlebot vs browser text hashes **match** on `/`, `/en`, `/ar`, and the admin login — **no SEO cloaking**. Raw body-hash divergence reported by the helper script is explained by per-request CSRF tokens (and minor dynamic noise), not bot-only content.

The primary open risk remains the **internet-exposed SoharAdmin login** at `/soharAdmin/site/login` (also via `/backend/web/`). reCAPTCHA v3 + Yii CSRF are present; there is no VPN/IP allowlist/MFA evidence. A single invalid login POST (exposure test, not credential guessing) still returns **HTTP 500** Yii `Error (#2)`, disclosing `/backend/web/css/site.css`, **Version 2.0**, and AdminLTE demo chrome (“Recent Activity” / “Tasks Progress”). Frontend **CSP** remains only `upgrade-insecure-requests`. Admin CSP is richer but still allows `'unsafe-inline'`.

**Positive delta vs 2026-08-06:** `robots.txt` now includes `Disallow` for `/soharAdmin/`, `/backend/`, and related paths (prior F-007 remediated).

**Verdict: CONDITIONAL GO** — no Critical findings; one High (public admin) has interim CAPTCHA/CSRF mitigations but must be network-restricted and MFA-hardened within 14 days for ASVS L2.

## Verdict

| | |
|---|---|
| **Production readiness** | **CONDITIONAL GO** |
| **Rationale** | No Critical open. High F-001 (public `/soharAdmin` admin) is partially mitigated by reCAPTCHA v3 + Yii CSRF + Cloudflare edge, but lacks VPN/IP allowlist/MFA required for airport CMS ASVS L2. Medium findings (login 500 disclosure, weak frontend CSP, admin CSP `unsafe-inline`) do not alone block conditional operation. No confirmed SEO cloaking or on-site spam. |
| **Blockers (must fix for unconditional GO)** | F-001 |
| **Recommended fix timeline** | High: ≤ 14 days; Medium: ≤ 30 days; Low/Info: next hardening cycle |

### Go / no-go rubric applied

- [x] No open Critical findings
- [x] No open High findings **without** mitigations (CONDITIONAL GO: F-001 mitigated by reCAPTCHA + CSRF; fix ≤ 14 days required)
- [ ] ASVS L2 controls fully verified — **gaps** on admin network isolation / MFA
- [x] Dynamic testing performed or limitation documented

## Threat model summary

| Item | Assessment |
|------|------------|
| **Purpose** | Public airport information: flights, services, travel info, bilingual UX |
| **Data** | Public content; possible PII via feedback forms; admin credentials; analytics (`UA-123318937-6`) |
| **Actors** | Anonymous internet, automated bots/scrapers, credential stuffers, authenticated CMS admins |
| **Trust boundaries** | Browser → Cloudflare → PHP/Yii (Plesk) → DB/files; third parties: Google Analytics, reCAPTCHA, cdnjs AdminLTE, related Oman Airports content links |
| **ASVS** | **L2** — public national airport portal + privileged CMS |
| **Severity scoping** | Public admin prioritized; no credentialed admin interior testing (auth guessing out of scope) |
| **Limitations** | Black-box live only; no source/repo access; Search Console not available; Google/Bing SERP CAPTCHA likely; DDG title extraction empty |

## Attack surface

| Surface | Location | Auth | Notes |
|---------|----------|------|-------|
| Public home | `/` | None | 302 → `/en` |
| English | `/en` | None | Title: Suhar Airport Official Site \| Flights, Services & Travel Info |
| Arabic | `/ar` | None | RTL localized |
| Admin login | `/soharAdmin/site/login` | Login + reCAPTCHA v3 | **Public Sign In** (Yii backend / SoharAdmin) |
| Admin aliases | `/soharAdmin`, `/soharAdmin/`, `/backend/web/` | Redirect → login | Structure disclosure |
| Robots | `/robots.txt` | None | `Allow: /` **plus** `Disallow` for `/soharAdmin/`, `/backend/`, runtime paths (**improved**) |
| Sitemap | `/sitemap.xml` | None | 35 URLs; bilingual; **no** admin URLs |
| security.txt | `/.well-known/security.txt` | None | **404** |
| Residual webshell path | `/ckfinder/SADF.php` | None | Clean **403** at edge |
| Search | `/en/search` | None | **HTTP 500** Yii Error (#2) |
| Feedback | `/en/feedback`, `/ar/feedback` | None | CSRF meta present |
| News | `/en/news`, `/ar/news` | None | Public CMS content |
| Disallowed probe paths | `/webanalyze/`, `/vendor/` | None | Cloudflare **502** (origin fault / blocked path) |

## Phase 0 — Recon / stack detection

| Signal | Evidence |
|--------|----------|
| CDN/WAF | `server: cloudflare`; `cdn-cgi/trace` → TLSv1.3, colo IAD |
| Origin platform | `x-powered-by: PleskLin` on HTML responses |
| Framework | Cookies `advanced-backend`, `_csrf-frontend` / `_csrf-backend`; meta csrf; assets `yii.js`, `yii.activeForm.js`; `/backend/web/` → **Yii2 Advanced** |
| Frontend libs | jQuery, Bootstrap, gtag **UA-123318937-6**; AdminLTE on admin login |
| TLS cert | CN `suharairport.co.om`, issuer Google Trust Services WE1; notBefore 2026-06-23, notAfter 2026-09-21; SAN `suharairport.co.om`, `*.suharairport.co.om` |
| DNS | Cloudflare anycast `104.21.49.43`, `172.67.158.207` (+ AAAA) |
| HTTP→HTTPS / apex | `http://www…` and `https://suharairport.co.om` → 301 to `https://www.suharairport.co.om/` |

## Phase 1 — Threat model / ASVS

Selected **ASVS L2**. Highest relevant data: CMS credentials and potential form PII. Public admin authentication surface elevates F-001 priority. No PCI/PHI in scope of public pages observed.

## Scan summary (Phase 2)

| Scan | Tool | Result |
|------|------|--------|
| Crawler differential | `node scripts/crawler-differential.mjs` on `/`, `/en`, `/ar`, `/soharAdmin/site/login` | Titles identical; `spam=false`; raw hash divergence flagged (CSRF noise). Artifact: `audit-artifacts/SUHAR-2026-08-13/crawler-differential-*.json` |
| Normalized UA compare | Manual Python normalize (CSRF/`?timestamp` stripped) | Desktop Googlebot text **equal** to browser; Googlebot Smartphone **equal** to mobile browser — **not cloaking** |
| Indexed-spam helper | `node scripts/spam-site-queries.mjs suharairport.co.om` | Manual Google/Bing URLs emitted; DDG 0 titles + query-echo `spamHits` = **false positives** |
| On-page spam regex | Live HTML `/`, `/en`, `/ar`, admin | No POLA777/KLIK365/casino/judi hits |
| Baseline repo scan | `scripts/scan.mjs` | N/A to live target (skill repo only; self-hits in scanner source) |

## SEO cloaking / indexed-spam (mandatory)

| Check | Result |
|-------|--------|
| Googlebot vs browser titles | **Match** on `/`, `/en`, `/ar`, admin login |
| Normalized body text | **Equal** across browser / Googlebot / Googlebot Smartphone / mobile |
| Spam brands in HTML | **None** detected |
| `site:` spam SERP (DDG) | No result titles; `spamHits` echo query terms only → **false positives** |
| Cloaking verdict | **No SEO cloaking confirmed** |

## Findings

### Summary

| Severity | Count (open) |
|----------|--------------|
| Critical | 0 |
| High | 1 |
| Medium | 3 |
| Low | 2 |
| Info | 5 |
| Remediated since prior | 1 (F-007) |

---

### F-001: Yii2 admin login publicly exposed at `/soharAdmin/site/login`

| Field | Value |
|-------|-------|
| **Severity** | High |
| **CVSS 3.1** | 7.5 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| **OWASP Top 10** | A01:2021 — Broken Access Control; A07:2021 — Identification and Authentication Failures |
| **API Top 10** | n/a |
| **ASVS** | V2.1 / V4.1 / V14.4.3 (admin interface isolation) |
| **WSTG** | WSTG-CONF-06, WSTG-ATHN-04 |
| **Proactive Control** | C1 — Access control; C7 — Authenticate correctly |
| **Location** | `https://www.suharairport.co.om/soharAdmin/site/login` |
| **Status** | Open (interim mitigations: reCAPTCHA v3 + Yii CSRF + Cloudflare) |

**Description**

The Yii2 Advanced **backend** Sign In UI (“SoharAdmin”) is reachable anonymously from the public internet. The form exposes `LoginForm[username]` / `LoginForm[password]`, `_csrf-backend`, and Google reCAPTCHA v3 (`render=6LcnG2st…`). No evidence of VPN, IP allowlist, Cloudflare Access, or MFA was observed. For an ASVS L2 airport CMS, internet-wide password authentication remains a high-risk surface even with CAPTCHA.

**Evidence**

```
GET /soharAdmin/site/login → HTTP/2 200
title: Sign In
form action="/soharAdmin/site/login"
fields: LoginForm[username], LoginForm[password], _csrf-backend, g-recaptcha-response
scripts: yii.js, yii.activeForm.js, recaptcha/api.js?render=6LcnG2st…
aliases: /soharAdmin → login; /backend/web/ → login
cookies: advanced-backend (Secure; HttpOnly — SameSite missing); _csrf-backend Secure;HttpOnly;SameSite=Lax
Artifact: audit-artifacts/SUHAR-2026-08-13/admin-login.html
```

**Impact**

Internet-scale credential stuffing/phishing against Sohar Airport CMS administrators; post-auth integrity risk to public content and configuration.

**Reproduction**

1. Open `https://www.suharairport.co.om/soharAdmin/site/login` without credentials.
2. Confirm Sign In UI renders with reCAPTCHA notice.
3. Do **not** attempt password guessing (out of scope).

**Remediation**

1. Restrict `/soharAdmin` and `/backend/web` at the edge (Cloudflare Access / VPN / IP allowlist).
2. Enforce MFA for all admin accounts.
3. Prefer a separate admin hostname not linked from the public site.
4. Keep `Disallow` for admin/backend in `robots.txt` (defense-in-depth only — already present as of this audit).

**Verification**

Unauthenticated public requests receive 403/404 at the edge; admin reachable only via approved identity; MFA enrollment verified.

---

### F-002: Invalid admin login POST returns HTTP 500 with Yii backend disclosure

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **CVSS 3.1** | 5.3 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V7.4.1, V14.3.2 |
| **WSTG** | WSTG-ERRH-01, WSTG-ERRH-02 |
| **Proactive Control** | C10 — Handle all errors and exceptions |
| **Location** | `POST /soharAdmin/site/login` (invalid reCAPTCHA token; nonexistent username — single probe) |
| **Status** | Open |

**Description**

A single non-destructive login POST with an invalid `g-recaptcha-response` (no password guessing) returns **HTTP 500** with Yii title `Error (#2)` and message “An internal server error occurred.” The error layout loads `/backend/web/css/site.css`, displays **Version 2.0**, and renders AdminLTE demo sidebar widgets (“Recent Activity” / “Tasks Progress”). This confirms backend routing/layout to anonymous attackers and indicates missing graceful handling of failed CAPTCHA validation.

**Evidence**

```
POST /soharAdmin/site/login → HTTP 500
title: Error (#2)
body includes: /backend/web/css/site.css ; "<b>Version</b> 2.0" ; AdminLTE demo widgets
Artifact: audit-artifacts/SUHAR-2026-08-13/login-post-error.html
```

**Impact**

Information disclosure aiding targeted Yii/AdminLTE attacks; degraded UX and potential availability noise under bot traffic.

**Reproduction**

1. GET `/soharAdmin/site/login` and capture `_csrf-backend`.
2. POST once with a nonexistent username, non-target password marker, and invalid `g-recaptcha-response`.
3. Observe HTTP 500 Yii error page (do not brute-force).

**Remediation**

Return generic auth/CAPTCHA failure on the login form; disable demo AdminLTE chrome on error pages; do not expose `/backend/web` asset paths or version strings on failure.

**Verification**

Invalid CAPTCHA/login yields HTTP 200/400 on the login form with a generic message and no backend asset/version disclosure.

---

### F-003: Frontend Content-Security-Policy is only `upgrade-insecure-requests`

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **CVSS 3.1** | 5.4 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V14.4.3 |
| **WSTG** | WSTG-CONF-02, WSTG-CLNT-03 |
| **Proactive Control** | C5 — Secure by default configurations |
| **Location** | Response `Content-Security-Policy` header on `/`, `/en`, `/ar` |
| **Status** | Open |

**Description**

Public frontend responses send `Content-Security-Policy: upgrade-insecure-requests` only. There is no `default-src` / `script-src` / `object-src` / `frame-ancestors` policy on the visitor site. (Admin login has a richer CSP, but still allows `'unsafe-inline'` — see F-004.)

**Evidence**

```
content-security-policy: upgrade-insecure-requests
```

**Impact**

Weak XSS containment if an injection path appears on the public site.

**Reproduction**

`curl -sI https://www.suharairport.co.om/en | grep -i content-security-policy`

**Remediation**

Deploy a restrictive frontend CSP with nonce/hash scripts; `object-src 'none'`; `frame-ancestors 'self'`.

**Verification**

Public pages emit a CSP that blocks inline script without nonce and fails XSS regression tests.

---

### F-004: Admin Content-Security-Policy allows `'unsafe-inline'` scripts/styles

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **CVSS 3.1** | 5.4 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V14.4.3 |
| **WSTG** | WSTG-CONF-02, WSTG-CLNT-03 |
| **Proactive Control** | C5 |
| **Location** | Response `Content-Security-Policy` header on `/soharAdmin/site/login` |
| **Status** | Open |

**Description**

Admin CSP includes useful constraints (`object-src 'none'`, `frame-ancestors 'self'`, scoped `script-src` hosts for Google/reCAPTCHA/cdnjs) but still allows `'unsafe-inline'` for scripts and styles, weakening XSS containment on the privileged surface.

**Evidence**

```
content-security-policy: upgrade-insecure-requests; object-src 'none'; frame-ancestors 'self';
  script-src 'self' 'unsafe-inline' https://www.google.com https://www.gstatic.com …;
  style-src 'self' 'unsafe-inline' …
```

**Impact**

Weakens XSS containment on the privileged admin surface.

**Reproduction**

`curl -sI https://www.suharairport.co.om/soharAdmin/site/login | grep -i content-security-policy`

**Remediation**

Adopt nonce or hash-based CSP; remove `'unsafe-inline'`; consider `strict-dynamic`.

**Verification**

Admin login CSP has no `'unsafe-inline'`; functional login + reCAPTCHA still works.

---

### F-005: `X-Powered-By: PleskLin` technology disclosure

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **CVSS 3.1** | 3.7 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V14.3.3 |
| **WSTG** | WSTG-INFO-08 |
| **Proactive Control** | C5 |
| **Location** | HTTP response headers |
| **Status** | Open |

**Description**

HTML responses include `x-powered-by: PleskLin`, disclosing hosting/control-panel family behind Cloudflare.

**Evidence**

```
x-powered-by: PleskLin
```

**Impact**

Fingerprinting aid for Plesk/PHP-targeted scans.

**Reproduction**

`curl -sI https://www.suharairport.co.om/en`

**Remediation**

Disable `X-Powered-By` at Plesk/origin (and strip at Cloudflare if needed).

**Verification**

Header absent on public HTML responses.

---

### F-006: Admin session cookie `advanced-backend` missing `SameSite`

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **CVSS 3.1** | 3.1 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration; A07:2021 — Identification and Authentication Failures |
| **ASVS** | V3.3.1 / V3.4.2 |
| **WSTG** | WSTG-SESS-02 |
| **Proactive Control** | C7 |
| **Location** | `Set-Cookie: advanced-backend` on `/soharAdmin/site/login` |
| **Status** | Open |

**Description**

`advanced-backend` is issued as `Secure; HttpOnly` but **without** `SameSite`, while `_csrf-backend` correctly includes `SameSite=Lax`. Frontend `_csrf-frontend` also uses `SameSite=Lax`.

**Evidence**

```
set-cookie: advanced-backend=…; path=/; secure; HttpOnly; HTTPOnly
set-cookie: _csrf-backend=…; path=/; secure; HttpOnly; SameSite=Lax; HTTPOnly
```

**Impact**

Weaker CSRF/session-riding posture on the admin session cookie versus CSRF cookie/frontend posture.

**Reproduction**

`curl -sI https://www.suharairport.co.om/soharAdmin/site/login | grep -i set-cookie`

**Remediation**

Set `SameSite=Lax` or `Strict` on `advanced-backend` in Yii cookie/session config.

**Verification**

Admin session cookie includes `SameSite=Lax` or stricter.

---

### F-007: `robots.txt` allows full crawl including admin paths — **REMEDIATED**

| Field | Value |
|-------|-------|
| **Severity** | Low (prior) |
| **CVSS 3.1** | n/a (closed) |
| **OWASP Top 10** | A05:2021 |
| **Location** | `https://www.suharairport.co.om/robots.txt` |
| **Status** | **Remediated** (observed 2026-08-13) |

**Description**

On 2026-08-06 this file was effectively allow-all. As of this audit it disallows admin/backend and related paths.

**Evidence**

```
User-agent: *
Allow: /

Disallow: /soharAdmin/
Disallow: /backend/
Disallow: /frontend/runtime/
Disallow: /sec/
Disallow: /webanalyze/

Sitemap: https://www.suharairport.co.om/sitemap.xml
```

**Note**

Defense-in-depth only — does **not** replace edge access control required by F-001.

---

### F-008: Public `/en/search` returns HTTP 500

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 (n/a) |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V7.4.1 |
| **WSTG** | WSTG-ERRH-01 |
| **Proactive Control** | C10 |
| **Location** | `GET https://www.suharairport.co.om/en/search` |
| **Status** | Open |

**Description**

`/en/search` (with or without query parameters) returns **HTTP 500** with Yii `Error (#2)`. The public error page uses the site chrome and a generic message; no stack trace or filesystem path leak was observed on this endpoint (unlike admin login F-002). A reflected XSS probe (`q=<script>…`) did not echo the raw payload (endpoint still 500).

**Evidence**

```
GET /en/search → HTTP 500
title: Error (#2)
Artifact: audit-artifacts/SUHAR-2026-08-13/search-error.html
```

**Impact**

Broken search UX; unhandled exception path in production.

**Remediation**

Fix search action; return controlled 200/400 responses.

---

### F-009: Missing `/.well-known/security.txt`

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 (n/a) |
| **OWASP Top 10** | A09:2021 — Security Logging and Monitoring Failures |
| **ASVS** | V14.1 |
| **WSTG** | WSTG-INFO-02 |
| **Proactive Control** | C9 |
| **Location** | `GET https://www.suharairport.co.om/.well-known/security.txt` |
| **Status** | Open |

**Description**

No RFC 9116 `security.txt` is published (HTTP 404 Yii Not Found page).

**Impact**

No standardized public security contact for responsible disclosure.

**Remediation**

Publish `security.txt` with contact, policy, and expiry.

---

### F-010: Residual `/ckfinder/SADF.php` path returns edge 403

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 (n/a) |
| **OWASP Top 10** | A05:2021 |
| **ASVS** | V12.5 / V14.5 |
| **WSTG** | WSTG-CONF-05 |
| **Proactive Control** | C5 |
| **Location** | `GET https://www.suharairport.co.om/ckfinder/SADF.php` |
| **Status** | Open (edge-blocked) |

**Description**

Historical webshell-path marker still responds **403 Forbidden** at the edge (795 bytes); no SQL/path leak observed.

**Impact**

Residual indicator; low risk while edge-blocked.

**Remediation**

Confirm origin delete of SADF/ckfinder artifacts; retain WAF deny; prefer 404 after deletion.

---

### F-011: Public `/backend/web/` path discloses Yii2 Advanced backend login layout

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 (covered under F-001 risk; path alias note) |
| **OWASP Top 10** | A05:2021 |
| **ASVS** | V14.5.1 |
| **WSTG** | WSTG-INFO-02, WSTG-CONF-06 |
| **Proactive Control** | C5 |
| **Location** | `GET https://www.suharairport.co.om/backend/web/` |
| **Status** | Open (alias of F-001) |

**Description**

`/backend/web/` serves the same Sign In UI as `/soharAdmin/site/login`, fingerprinting Yii2 Advanced backend routing.

**Impact**

Framework fingerprinting; simplifies targeting of F-001.

**Remediation**

Block `/backend/` at the edge as part of F-001 remediation.

---

### F-012: Disallowed paths `/webanalyze/` and `/vendor/` return Cloudflare 502

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 (n/a) |
| **OWASP Top 10** | A05:2021 |
| **ASVS** | V14.5 |
| **WSTG** | WSTG-INFO-02 |
| **Proactive Control** | C5 |
| **Location** | `GET /webanalyze/`, `GET /vendor/` |
| **Status** | Open |

**Description**

Paths listed in (or adjacent to) hardened robots rules return Cloudflare **HTTP 502** with a short plain body rather than a clean 404. This suggests origin misconfiguration or an upstream failure for blocked/legacy paths.

**Evidence**

```
GET /webanalyze/ → 502 (16 bytes, text/plain)
GET /vendor/ → 502 (16 bytes, text/plain)
/sec/ → 404 (clean Yii Not Found)
```

**Impact**

Minor reconnaissance signal; potential availability/noise under scanners.

**Remediation**

Return consistent 404 at the edge for non-public paths; ensure origin does not error on probe traffic.

---

## OWASP Top 10 coverage matrix

| ID | Category | Findings | Notes |
|----|----------|----------|-------|
| A01 | Broken Access Control | F-001 | Public admin |
| A02 | Cryptographic Failures | — | TLS 1.3 + HSTS observed |
| A03 | Injection | — | No confirmed injection; search 500 blocked deeper probes |
| A04 | Insecure Design | — | CAPTCHA present; MFA absent (design gap under A07/F-001) |
| A05 | Security Misconfiguration | F-002–F-006, F-008, F-010–F-012 | Headers, errors, residual paths |
| A06 | Vulnerable Components | — | Black-box; AdminLTE/Yii versions not fully inventoryable |
| A07 | Auth Failures | F-001, F-006 | Public password admin; cookie SameSite gap |
| A08 | Integrity Failures | — | No CI/CD or package signing surface in live scope |
| A09 | Logging/Monitoring | F-009 | No security.txt; logging not observable externally |
| A10 | SSRF | — | No obvious URL-fetch feature tested |

## ASVS compliance summary

| Level | Controls checked | Passed | Failed |
|-------|------------------|--------|--------|
| L2 | Transport, cookies (CSRF), CSRF tokens, CAPTCHA, headers baseline, admin isolation, MFA, CSP | Partial (TLS/HSTS/CSRF/CAPTCHA/cookie flags on CSRF cookies) | Admin isolation/MFA (F-001), CSP (F-003/F-004), error handling (F-002), admin SameSite (F-006) |

## Remediation roadmap

| Priority | Finding | Effort | Owner | Target date |
|----------|---------|--------|-------|-------------|
| 1 | F-001 Public SoharAdmin | Medium (edge Access + MFA) | Infra / AppSec | ≤ 14 days |
| 2 | F-002 Login POST 500 disclosure | Low | App | ≤ 30 days |
| 3 | F-003 Frontend CSP hardening | Medium | App / CDN | ≤ 30 days |
| 4 | F-004 Admin CSP remove unsafe-inline | Medium | App | ≤ 30 days |
| 5 | F-006 Admin session SameSite | Low | App | Next hardening cycle |
| 6 | F-005 Remove X-Powered-By | Low | Hosting | Next hardening cycle |
| 7 | F-008 Fix `/en/search` 500 | Low | App | Next hardening cycle |
| 8 | F-009 security.txt | Low | AppSec | Next hardening cycle |
| 9 | F-010 Remove residual ckfinder/SADF | Low | Infra | Next hardening cycle |
| 10 | F-011 Block `/backend/web` publicly | Low (with F-001) | Infra | ≤ 14 days |
| 11 | F-012 Normalize 502 → 404 for blocked paths | Low | Infra / CDN | Next hardening cycle |
| — | F-007 robots.txt Disallow admin | — | — | **Done** (2026-08-13) |

## Delta vs 2026-08-06

| Item | 2026-08-06 | 2026-08-13 |
|------|------------|------------|
| Verdict | CONDITIONAL GO | **CONDITIONAL GO** (unchanged) |
| F-001 public admin | Open High | Still Open High |
| F-002 login 500 | Open Medium | Still Open Medium (`Version 2.0` still present) |
| Frontend CSP | Medium (upgrade-only) | Still Medium |
| Admin CSP | Medium (`unsafe-inline`) | Still Medium (policy otherwise richer) |
| robots.txt | Low Allow-all (F-007) | **Remediated** — Disallow admin/backend |
| SEO cloaking | Not confirmed | Not confirmed (normalized hashes equal) |
| On-page spam | None | None |
| New | — | F-012 Cloudflare 502 on `/webanalyze/`, `/vendor/` |

## Appendix

### Tools used

- `scripts/crawler-differential.mjs`
- `scripts/spam-site-queries.mjs`
- `scripts/scan.mjs` (repo baseline only)
- `curl`, `openssl s_client`, `dig`, Python normalized UA compare
- Manual WSTG subset (CONF/ATHN/SESS/ERRH/CLNT)

### Limitations

- Production black-box only; no source code, admin credentials, or Search Console access.
- No credential stuffing, lockout exhaustion, or destructive tests.
- Dependency CVEs (A06) not fully assessable without composer.lock / package inventory.
- DDG HTML search returned zero result titles; indexed-spam relies on on-page checks + manual SERP URLs.

### Positive observations

- HTTPS enforced (HTTP→HTTPS, apex→www).
- TLS 1.3 via Cloudflare; valid Google Trust Services certificate through 2026-09-21.
- HSTS enabled; `X-Content-Type-Options: nosniff`; `X-Frame-Options: SAMEORIGIN`.
- Yii CSRF on frontend and admin; reCAPTCHA v3 on admin login.
- TRACE method rejected (HTTP 405).
- Sitemap excludes admin URLs.
- `robots.txt` now disallows admin/backend (improvement).
- No confirmed SEO cloaking or on-page spam brands.

### Artifacts (gitignored)

Large captures under `audit-artifacts/SUHAR-2026-08-13/` (HTML, headers, crawler/spam JSON).

---

*Report generated by fable-securityaudit. Standards: OWASP Top 10 2021, API Top 10 2023, ASVS 4.0, WSTG, CVSS 3.1.*
