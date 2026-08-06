# Security Audit Report — SUHAR

| Field | Value |
|-------|-------|
| **Project** | SUHAR (Sohar Airport public portal) |
| **Airport label** | SUHAR |
| **Auditor** | fable-securityaudit |
| **Date** | 2026-08-06 (Asia/Muscat) |
| **Scope** | Live production audit-only: `https://www.suharairport.co.om` (+ `/en`, `/ar`, public `/soharAdmin` exposure only — no credential guessing) |
| **ASVS Level** | L2 (public airport portal with privileged Yii2 admin CMS) |
| **Detected stacks** | PHP / Yii2 Advanced (frontend + backend), Cloudflare, PleskLin origin |
| **Dynamic testing** | Performed (non-destructive WSTG subset on production) |

## Executive summary

Sohar Airport’s public site is reachable and serves bilingual content (`/` → `/en`, `/ar`) from a **Yii2 Advanced** application behind **Cloudflare**, with origin signals of **Plesk** (`X-Powered-By: PleskLin`). Transport hygiene is generally solid: **TLS 1.3**, **HSTS**, frontend session/CSRF cookies marked **Secure; HttpOnly; SameSite=Lax**, and a baseline set of browser hardening headers. Live HTML across browser and crawler personas showed **no gambling/SEO spam brands**. Googlebot vs browser titles match; body-hash divergence is explained by cache-buster query params and **responsive mobile layout** (Googlebot Smartphone matches a normal mobile browser — not cloaking).

The primary open risk remains the **internet-exposed SoharAdmin login** at `/soharAdmin/site/login` (also via `/backend/web/`). reCAPTCHA v3 + Yii CSRF are present; there is no VPN/IP allowlist/MFA evidence. A single invalid login POST (exposure test, not credential guessing) returns **HTTP 500** Yii `Error (#2)`, disclosing `/backend/web/css/site.css`, **Version 2.0**, and AdminLTE demo chrome. Frontend **CSP** is only `upgrade-insecure-requests`. `robots.txt` is `Allow: /` with **no** `Disallow` for admin/backend paths. Indexed-spam SERP helpers via DuckDuckGo returned zero result titles (query-echo `spamHits` treated as false positives).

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
| **Trust boundaries** | Browser → Cloudflare → PHP/Yii (Plesk) → DB/files; third parties: Google Analytics, reCAPTCHA, cdnjs AdminLTE, Oman Airports related links, weather widgets |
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
| Robots | `/robots.txt` | None | `User-agent: *` / `Allow: /` only — **no admin Disallow** |
| Sitemap | `/sitemap.xml` | None | 35 URLs; bilingual; **no** admin URLs |
| security.txt | `/.well-known/security.txt` | None | **404** |
| Residual webshell path | `/ckfinder/SADF.php` | None | Clean **403** at edge |
| Search | `/en/search` | None | **HTTP 500** Yii Error (#2) |
| Feedback | `/en/feedback`, `/ar/feedback` | None | CSRF meta present |
| News | `/en/news`, `/ar/news` | None | Public CMS content |

## Phase 0 — Recon / stack detection

| Signal | Evidence |
|--------|----------|
| CDN/WAF | `server: cloudflare`; `cdn-cgi/trace` → TLSv1.3, colo IAD |
| Origin platform | `x-powered-by: PleskLin` on HTML responses |
| Framework | Cookies `advanced-frontend` / `advanced-backend`, `_csrf-frontend` / `_csrf-backend`; meta csrf; assets `yii.js`, `yii.activeForm.js`; `/backend/web/` → **Yii2 Advanced** |
| Frontend libs | jQuery, Bootstrap, gtag **UA-123318937-6**; AdminLTE **2.4.18** on admin |
| TLS cert | CN `suharairport.co.om`, issuer Google Trust Services WE1; notBefore 2026-06-23, notAfter 2026-09-21 |
| DNS | Cloudflare anycast `104.21.49.43`, `172.67.158.207` (+ AAAA) |
| HTTP→HTTPS / apex | `http://www…` and `https://suharairport.co.om` → 301 to `https://www.suharairport.co.om/` |

## Phase 1 — Threat model / ASVS

Selected **ASVS L2**. Highest relevant data: CMS credentials and potential form PII. Public admin authentication surface elevates F-001 priority. No PCI/PHI in scope of public pages observed.

## Scan summary (Phase 2)

| Scan | Tool | Result |
|------|------|--------|
| Crawler differential | `node scripts/crawler-differential.mjs` on `/`, `/en`, `/ar`, `/soharAdmin/site/login` | Titles identical across personas; `spam=false`; raw hash divergence flagged (see SEO section). Artifact: `audit-artifacts/SUHAR-2026-08-06/crawler-differential-*.json` |
| Normalized UA compare | Manual Python normalize + mobile parity | Desktop Googlebot text **equal** to browser; Googlebot Smartphone **equal** to mobile Chrome — **not cloaking**. Residual diffs = CSS `?timestamp` cache busters |
| Indexed-spam helper | `node scripts/spam-site-queries.mjs suharairport.co.om` | Manual Google/Bing URLs emitted; DDG 0 titles + query-echo `spamHits` = **false positives** |
| On-page spam regex | Live HTML `/`, `/en`, `/ar`, admin | No POLA777/KLIK365/casino/judi hits |
| Baseline repo scan | `scripts/scan.mjs` | N/A to live target (skill repo only; self-hits in scanner source) |

## SEO cloaking / indexed-spam (mandatory)

| Check | Result |
|-------|--------|
| Googlebot vs browser titles | **Match** on `/`, `/en`, `/ar`, admin login |
| Googlebot Smartphone | Smaller HTML = **responsive mobile** layout (matches normal mobile UA); not bot-only spam |
| Spam brands in HTML | **None** detected |
| `site:` spam SERP (DDG) | No result titles; `spamHits` echo query terms only → **false positives** |
| Cloaking verdict | **No SEO cloaking confirmed** |

## Findings

### Summary

| Severity | Count |
|----------|-------|
| Critical | 0 |
| High | 1 |
| Medium | 3 |
| Low | 3 |
| Info | 4 |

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
Artifact: audit-artifacts/SUHAR-2026-08-06/admin-login.html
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
4. Add `Disallow` for admin/backend in `robots.txt` (defense-in-depth only).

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
body includes: /backend/web/css/site.css ; "Version 2.0" ; AdminLTE demo widgets
Artifact: audit-artifacts/SUHAR-2026-08-06/login-post-error.html
```

**Impact**

Information disclosure aiding targeted Yii/AdminLTE attacks; degraded UX and potential availability noise under bot traffic.

**Reproduction**

1. GET login page; capture `_csrf-backend`.
2. POST with invalid username/password and `g-recaptcha-response=invalid` (one request only).
3. Observe HTTP 500 Yii error page (not a generic validation failure).

**Remediation**

Handle reCAPTCHA/auth failures with HTTP 400/422 and a generic login error; never render backend demo layouts or version strings on auth failures; ensure `YII_DEBUG` remains false in production.

**Verification**

Invalid CAPTCHA/login yields generic 200/422 login form error without `/backend/web` asset paths or version disclosure.

---

### F-003: Frontend Content-Security-Policy is only `upgrade-insecure-requests`

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **CVSS 3.1** | 5.4 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V14.4.3 |
| **WSTG** | WSTG-CONF-02, WSTG-CLNT-03 |
| **Proactive Control** | C5 — Validate all inputs / establish security controls |
| **Location** | Response `Content-Security-Policy` on `/`, `/en`, `/ar` |
| **Status** | Open |

**Description**

Public frontend responses send `Content-Security-Policy: upgrade-insecure-requests` only. There is no `default-src` / `script-src` / `object-src` / `frame-ancestors` policy on the visitor site. (Admin login has a richer CSP, but still allows `'unsafe-inline'` — see F-004.)

**Evidence**

```
curl -sI https://www.suharairport.co.om/en
content-security-policy: upgrade-insecure-requests
```

**Impact**

Weak XSS containment if an injection path appears in public content or third-party script compromise.

**Reproduction**

1. `curl -sI https://www.suharairport.co.om/en | grep -i content-security-policy`
2. Observe policy contains only `upgrade-insecure-requests`.

**Remediation**

Deploy a restrictive frontend CSP with nonce/hash-based scripts; set `object-src 'none'`, `frame-ancestors 'self'`, and explicit `script-src`/`style-src` allowlists.

**Verification**

CSP evaluator / browser console shows no violations for legitimate pages; `'unsafe-inline'` removed where possible.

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
| **Location** | `Content-Security-Policy` on `/soharAdmin/site/login` |
| **Status** | Open |

**Description**

Admin CSP includes useful constraints (`object-src 'none'`, `frame-ancestors 'self'`, scoped third-party hosts) but allows `script-src` / `style-src` **`'unsafe-inline'`**, reducing XSS mitigation effectiveness on the privileged surface.

**Evidence**

```
content-security-policy: ... script-src 'self' 'unsafe-inline' https://www.google.com ...;
  style-src 'self' 'unsafe-inline' https://fonts.googleapis.com ...
```

**Impact**

Weakens XSS containment on the admin login/application surface if an injection path appears.

**Reproduction**

`curl -sI https://www.suharairport.co.om/soharAdmin/site/login | grep -i content-security-policy`

**Remediation**

Adopt nonce or hash-based CSP for admin; remove `'unsafe-inline'`; consider `strict-dynamic`.

**Verification**

Admin pages function with nonce CSP; policy no longer contains `'unsafe-inline'`.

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

HTML responses include `x-powered-by: PleskLin`, revealing the hosting control panel / PHP stack behind Cloudflare.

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

Header absent on public responses.

---

### F-006: Admin session cookie `advanced-backend` missing `SameSite`

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **CVSS 3.1** | 3.1 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration; A07:2021 |
| **ASVS** | V3.3.1 / V3.4.2 |
| **WSTG** | WSTG-SESS-02 |
| **Proactive Control** | C7 |
| **Location** | `Set-Cookie: advanced-backend` on admin login |
| **Status** | Open |

**Description**

The Yii backend session cookie is `Secure; HttpOnly` but **omits `SameSite`**, while `_csrf-backend` and frontend cookies correctly set `SameSite=Lax`. Missing SameSite increases CSRF/session-riding risk for browsers that do not default strictly.

**Evidence**

```
set-cookie: advanced-backend=...; path=/; secure; HttpOnly; HTTPOnly
set-cookie: _csrf-backend=...; path=/; secure; HttpOnly; SameSite=Lax; HTTPOnly
```

**Impact**

Slightly weaker session CSRF posture on the privileged admin app versus frontend.

**Reproduction**

`curl -sI https://www.suharairport.co.om/soharAdmin/site/login | grep -i set-cookie`

**Remediation**

Set `SameSite=Lax` (or `Strict` if compatible) on `advanced-backend` session cookies in Yii cookie validation config.

**Verification**

Admin session cookie includes `SameSite=Lax` or `Strict`.

---

### F-007: `robots.txt` allows full crawl including admin paths

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **CVSS 3.1** | 3.7 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V14.5.1 |
| **WSTG** | WSTG-INFO-01, WSTG-CONF-06 |
| **Proactive Control** | C5 |
| **Location** | `https://www.suharairport.co.om/robots.txt` |
| **Status** | Open |

**Description**

`robots.txt` contains only `User-agent: *` / `Allow: /`. Unlike peer Oman airport portals that `Disallow` `/…Admin/` and `/backend/`, Sohar does not discourage crawler discovery of the public admin login. Note: robots rules are not an access-control mechanism.

**Evidence**

```
User-agent: *
Allow: /
```

(22 bytes; artifact `audit-artifacts/SUHAR-2026-08-06/robots.txt`)

**Impact**

Increases likelihood of admin URL indexing and bot discovery; compounding F-001 exposure.

**Reproduction**

`curl -s https://www.suharairport.co.om/robots.txt`

**Remediation**

Add `Disallow: /soharAdmin/` and `Disallow: /backend/` (and runtime paths). Still enforce edge access control (F-001).

**Verification**

`robots.txt` disallows admin/backend; Search Console shows admin URLs not indexed.

---

### F-008: Public `/en/search` returns HTTP 500

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 — n/a (availability/quality; generic error page) |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V7.4.1 |
| **WSTG** | WSTG-ERRH-01 |
| **Proactive Control** | C10 |
| **Location** | `GET /en/search` |
| **Status** | Open |

**Description**

`/en/search` (with or without query parameters) returns **HTTP 500** with Yii `Error (#2)`. The public error page uses the site chrome and a generic message; no stack trace or filesystem path leak was observed on this endpoint (unlike admin login F-002).

**Evidence**

```
GET /en/search → 500 title Error (#2)
Artifact: audit-artifacts/SUHAR-2026-08-06/en-search-500.html
```

**Impact**

Broken search UX; signals incomplete production hardening / unhandled exception path.

**Reproduction**

Open `https://www.suharairport.co.om/en/search`.

**Remediation**

Fix the search action exception; return HTTP 200/400 with a controlled empty-results or validation message.

**Verification**

`/en/search` returns non-500 with safe messaging.

---

### F-009: Missing `/.well-known/security.txt`

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 |
| **OWASP Top 10** | A09:2021 — Security Logging and Monitoring Failures (disclosure/contact gap) |
| **ASVS** | V14.1 |
| **WSTG** | WSTG-INFO-02 |
| **Proactive Control** | C9 |
| **Location** | `https://www.suharairport.co.om/.well-known/security.txt` |
| **Status** | Open |

**Description**

No RFC 9116 security contact file is published (HTTP 404). Peer portals in this airport group sometimes expose contact + expiry metadata.

**Evidence**

`GET /.well-known/security.txt` → 404 Not Found (#404)

**Impact**

Slower responsible disclosure channel for external researchers.

**Remediation**

Publish `/.well-known/security.txt` with contact, policy URL, and expiry.

**Verification**

URL returns 200 with valid security.txt fields.

---

### F-010: Residual `/ckfinder/SADF.php` path returns edge 403

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 (blocked; residual path hygiene) |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V12.5 / V14.5 |
| **WSTG** | WSTG-CONF-05 |
| **Proactive Control** | C5 |
| **Location** | `https://www.suharairport.co.om/ckfinder/SADF.php` |
| **Status** | Open (edge-blocked; confirm origin deletion) |

**Description**

Historical webshell/probe path still exists as a URL that returns Cloudflare/origin **403** (not 404). Response is a generic forbidden page without SQL/path leak. Confirm the file is removed at origin and keep the edge deny rule.

**Evidence**

```
GET /ckfinder/SADF.php → 403 Forbidden (795 bytes)
GET /ckfinder/ → 403
```

**Impact**

Residual attack surface marker; low risk while edge-blocked, higher if origin rule regresses.

**Remediation**

Delete origin artifacts under `/ckfinder/` if unused; retain WAF deny; prefer 404 after deletion.

**Verification**

Origin filesystem has no `SADF.php`; public response 404.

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
| **Location** | `https://www.suharairport.co.om/backend/web/` |
| **Status** | Open (alias of F-001) |

**Description**

`/backend/web/` redirects/serves the same Sign In UI as `/soharAdmin/site/login`, confirming Yii2 Advanced backend layout to unauthenticated users.

**Evidence**

`GET /backend/web/` → 200 Sign In (same form/CSRF/reCAPTCHA pattern)

**Impact**

Framework fingerprinting; simplifies targeting of F-001.

**Remediation**

Block `/backend/` at the edge; expose admin only on a private host after F-001 controls.

**Verification**

Public `/backend/web/` returns 403/404.

---

## OWASP Top 10 coverage matrix

| ID | Category | Findings | Notes |
|----|----------|----------|-------|
| A01 | Broken Access Control | F-001 | Public admin |
| A02 | Cryptographic Failures | — | TLS 1.3 + HSTS observed |
| A03 | Injection | — | Search broken (500); no confirmed SQLi/XSS; no credentialed tests |
| A04 | Insecure Design | — | CAPTCHA present; MFA absent (design gap under A07/F-001) |
| A05 | Security Misconfiguration | F-002–F-007, F-008, F-010, F-011 | Headers, errors, robots, residual paths |
| A06 | Vulnerable Components | — | AdminLTE 2.4.18 noted; no authenticated dependency audit |
| A07 | Auth Failures | F-001, F-006 | Public password admin; cookie SameSite gap |
| A08 | Integrity Failures | — | Not fully testable black-box |
| A09 | Logging/Monitoring | F-009 | No security.txt; logging not observable externally |
| A10 | SSRF | — | No URL-fetch features confirmed in public scope |

## ASVS compliance summary

| Level | Controls checked | Passed | Failed |
|-------|------------------|--------|--------|
| L2 | Transport, cookies (frontend), CSRF, CAPTCHA, headers baseline, admin isolation, MFA, CSP | Partial (TLS/HSTS/CSRF/CAPTCHA/cookie flags frontend) | Admin isolation/MFA (F-001), CSP (F-003/F-004), error handling (F-002), admin SameSite (F-006) |

## Remediation roadmap

| Priority | Finding | Effort | Owner | Target date |
|----------|---------|--------|-------|-------------|
| 1 | F-001 Public SoharAdmin | Medium (edge Access + MFA) | Infra / AppSec | ≤ 14 days |
| 2 | F-002 Login POST 500 disclosure | Low | App | ≤ 30 days |
| 3 | F-003 Frontend CSP hardening | Medium | App / CDN | ≤ 30 days |
| 4 | F-004 Admin CSP remove unsafe-inline | Medium | App | ≤ 30 days |
| 5 | F-006 Admin session SameSite | Low | App | Next hardening cycle |
| 6 | F-007 robots.txt Disallow admin | Low | App / SEO | Next hardening cycle |
| 7 | F-005 Remove X-Powered-By | Low | Hosting | Next hardening cycle |
| 8 | F-008 Fix `/en/search` 500 | Low | App | Next hardening cycle |
| 9 | F-009 security.txt | Low | AppSec | Next hardening cycle |
| 10 | F-010 Confirm SADF origin delete | Low | Hosting | Next hardening cycle |
| 11 | F-011 Block `/backend/web` publicly | Low (with F-001) | Infra | ≤ 14 days |

## Appendix

### Tools used

- `scripts/crawler-differential.mjs`
- `scripts/spam-site-queries.mjs`
- `scripts/scan.mjs` (repo baseline only)
- `curl`, `openssl`, Python urllib normalization
- Manual WSTG subset (AUTHN/CONF/SESS/ERRH/CLNT)

### Limitations

- Production audit-only: no credential guessing, no destructive payloads, no authenticated CMS interior.
- No application source code or dependency lockfile for the live site.
- Google/Bing `site:` SERP verification not completed (automation CAPTCHA risk); DDG returned zero titles.
- Rate-limit / lockout behavior not fully exercised to avoid account impact.

### Positive observations

- TLS 1.3 via Cloudflare; HTTPS enforced from HTTP and apex.
- HSTS present (admin also sends `includeSubDomains; preload`).
- Frontend cookies: `Secure; HttpOnly; SameSite=Lax`.
- Admin login protected by Yii CSRF + Google reCAPTCHA v3.
- No SEO cloaking; Googlebot desktop text matches browser; smartphone UA matches mobile browser.
- No on-page gambling/pharma spam markers.
- `/ckfinder/SADF.php` edge-blocked (403) without path/SQL leak.
- Sitemap does not list admin URLs.
- TRACE → 405; common WP/phpinfo probes → 404.

### Artifacts

| Path | Description |
|------|-------------|
| `audit-artifacts/SUHAR-2026-08-06/` | Headers, HTML captures, crawler/spam JSON, login POST error, UA samples |
| `SECURITY-AUDIT-FINDINGS-SUHAR-2026-08-06.json` | Machine-readable findings |

### Comparison to prior SUHAR audit (2026-07-30)

| Theme | 2026-07-30 | 2026-08-06 |
|-------|------------|------------|
| Verdict | CONDITIONAL GO | **CONDITIONAL GO** (unchanged) |
| Public admin | Open High | Still open High |
| Login POST 500 | Not emphasized / may vary | Confirmed Medium (F-002) |
| Frontend CSP | Medium (upgrade-only) | Still Medium (F-003) |
| SEO cloaking | None | None (mobile parity confirmed) |
| On-page spam | Clean | Clean |
| SADF | Edge 403 | Edge 403 (F-010) |
| robots.txt | — | New Low: Allow-all (F-007) |

---

*Report generated by fable-securityaudit. Standards: OWASP Top 10 2021, API Top 10 2023, ASVS 4.0, WSTG, CVSS 3.1.*
