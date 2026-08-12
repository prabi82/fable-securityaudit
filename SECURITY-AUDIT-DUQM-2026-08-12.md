# Security Audit Report — DUQM

| Field | Value |
|-------|-------|
| **Project** | DUQM (Duqm Airport public portal) |
| **Airport label** | DUQM |
| **Auditor** | fable-securityaudit |
| **Date** | 2026-08-12 (Asia/Muscat) |
| **Scope** | Live production audit-only: `https://www.duqmairport.co.om` (+ `/en`, `/ar`, public `/duqumAdmin` exposure only — no credential guessing) |
| **ASVS Level** | L2 (public airport portal with privileged Yii2 admin CMS) |
| **Detected stacks** | PHP / Yii2 Advanced (frontend + backend), Cloudflare, PleskLin origin |
| **Dynamic testing** | Performed (non-destructive WSTG subset on production) |
| **Prior audit** | 2026-08-05 (CONDITIONAL GO) — re-validation run |

## Executive summary

Duqm Airport’s public site remained reachable on 2026-08-12 and continues to serve bilingual content (`/`, `/en`, `/ar`) from a **Yii2 Advanced** application behind **Cloudflare**, with origin signals of **Plesk** (`X-Powered-By: PleskLin`). Transport is **TLS 1.3** with HSTS `max-age=31536000` (this run did **not** observe `includeSubDomains` or `preload` tokens previously noted). Frontend/backend session and CSRF cookies remain **Secure; HttpOnly; SameSite=Lax**. Live HTML and browser review found **no gambling/SEO spam brands**. Prior Highs from earlier 2026-07-29 observations (SADF AJAX beacon on login, `/sec/` mysqli/path leak, missing cookie flags) remain **mitigated**.

Open risks are stable versus 2026-08-05: the **internet-exposed DuqmAdmin login** at `/duqumAdmin/site/login` (reCAPTCHA v3 + CSRF; no VPN/IP allowlist/MFA evidence), **HTTP 500** Yii `Error (#2)` disclosure on invalid login POST, and CSP `'unsafe-inline'`. Googlebot-vs-browser body hashes diverge only on CSRF tokens / benign CSS `height: N%` — after normalization **identical** (not SEO cloaking). Google SERP checks were **CAPTCHA-blocked**; Bing spam-term `site:` queries returned **0** results; on-page HTML is clean.

**Verdict: CONDITIONAL GO** — no Critical findings; one High (public admin) has interim CAPTCHA/CSRF mitigations but must be network-restricted and MFA-hardened within 14 days for ASVS L2.

## Verdict

| | |
|---|---|
| **Production readiness** | **CONDITIONAL GO** |
| **Rationale** | No Critical open. High F-001 (public `/duqumAdmin` admin) is partially mitigated by reCAPTCHA v3 + Yii CSRF + Cloudflare edge, but lacks VPN/IP allowlist/MFA required for airport CMS ASVS L2. Medium findings (verbose login 500, CSP `unsafe-inline`) do not alone block conditional operation. No confirmed SEO cloaking or on-site spam. |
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
| **Data** | Public content; possible PII via feedback/newsletter forms; admin credentials; analytics (UA-123318937-5); weather API |
| **Actors** | Anonymous internet, automated bots/scrapers, credential stuffers, authenticated CMS admins |
| **Trust boundaries** | Browser → Cloudflare → PHP/Yii (Plesk) → DB/files; third parties: Google Analytics/Tag Manager, reCAPTCHA, weatherapi.com, apps.omanairports.com, cdnjs, Google Maps embed |
| **ASVS** | **L2** — public national airport portal + privileged CMS |
| **Severity scoping** | Public admin prioritized; no credentialed admin interior testing (auth guessing out of scope) |
| **Limitations** | Black-box live only; no source/repo access; Search Console not available; Google SERP CAPTCHA blocked |

## Attack surface

| Surface | Location | Auth | Notes |
|---------|----------|------|-------|
| Public home | `/` | None | Title: Duqm Airport - A Part Of Oman Airports |
| English | `/en` | None | Title: Duqm Airport Official Site \| Flights, Services & Travel Info |
| Arabic | `/ar` | None | RTL localized |
| Admin login | `/duqumAdmin/site/login` | Login + reCAPTCHA v3 | **Public Sign In** (Yii backend / DuqmAdmin) |
| Admin aliases | `/duqumAdmin`, `/duqumAdmin/`, `/backend/web/` | Redirect → login | Structure disclosure |
| Robots | `/robots.txt` | None | Disallows `/duqumAdmin/`, `/backend/`, `/frontend/runtime/`, `/sec/` |
| Sitemap | `/sitemap.xml` | None | Present; 43 bilingual URLs |
| security.txt | `/.well-known/security.txt` | None | Contact + Expires 2027-07-29 |
| Sensitive dirs | `/sec/`, `/ckfinder/`, `/ckfinder/SADF.php` | None | Clean **403** (no path/SQL leak) |
| Feedback | `/en/feedback`, `/ar/feedback` | None | CSRF meta present |

## Phase 0 — Recon / stack detection

| Signal | Evidence |
|--------|----------|
| CDN/WAF | `server: cloudflare`; `cdn-cgi/trace` → TLSv1.3, colo IAD |
| Origin platform | `x-powered-by: PleskLin` on HTML responses |
| Framework | Cookies `advanced-frontend` / `advanced-backend`, `_csrf-frontend` / `_csrf-backend`; meta csrf; assets `yii.js`, `yii.activeForm.js`; `/backend/web/` → **Yii2 Advanced** |
| Frontend libs | jQuery **3.7.1**, Bootstrap (bundled), AdminLTE **2.4.18** (admin), gtag **UA-123318937-5** |
| TLS cert | CN `duqmairport.co.om`, issuer Google Trust Services WE1; notBefore 2026-07-01, notAfter 2026-09-29 |
| DNS | Cloudflare anycast `104.21.78.34`, `172.67.215.99` (+ AAAA) |
| HTTP→HTTPS / apex | `http://www…` and `https://duqmairport.co.om` → 301 to `https://www.duqmairport.co.om/` |

## Phase 1 — Threat model / ASVS

Selected **ASVS L2**. Highest relevant data: CMS credentials and potential form PII. Public admin authentication surface elevates F-001 priority. No PCI/PHI in scope of public pages observed.

## Scan summary (Phase 2)

| Scan | Tool | Result |
|------|------|--------|
| Crawler differential | `node scripts/crawler-differential.mjs` on `/`, `/en`, `/ar`, `/duqumAdmin/site/login` | Titles identical across personas; `spam=false`; raw hash divergence only (see F-008). Artifact: `audit-artifacts/DUQM-2026-08-12/crawler-differential-*.json` |
| Normalized UA compare | Manual Python normalize (CSRF + `height: N%` + cache-busters) | **norm hashes identical** browser vs Googlebot on all four URLs — not cloaking |
| Indexed-spam helper | `node scripts/spam-site-queries.mjs duqmairport.co.om` | Manual Google/Bing URLs emitted; DDG 0 titles + query-echo `spamHits` = **false positives** |
| Browser SERP | Computer-use agent | Google CAPTCHA blocked; Bing `KLIK365`/`casino` site queries → **0 results**; homepage/en/ar clean; admin login confirmed |
| Baseline repo scan | `scripts/scan.mjs` | N/A to live target (skill repo only) |

## Findings

### Summary

| Severity | Count |
|----------|-------|
| Critical | 0 |
| High | 1 |
| Medium | 2 |
| Low | 3 |
| Info | 4 |

---

### F-001: Yii2 admin login publicly exposed at `/duqumAdmin/site/login`

| Field | Value |
|-------|-------|
| **Severity** | High |
| **CVSS 3.1** | 7.5 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| **OWASP Top 10** | A01:2021 — Broken Access Control; A07:2021 — Identification and Authentication Failures |
| **API Top 10** | n/a |
| **ASVS** | V2.1 / V4.1 / V14.4.3 (admin interface isolation) |
| **WSTG** | WSTG-CONF-06, WSTG-ATHN-04 |
| **Proactive Control** | C1 — Access control; C7 — Authenticate correctly |
| **Location** | `https://www.duqmairport.co.om/duqumAdmin/site/login` |
| **Status** | Open (interim mitigations: reCAPTCHA v3 + Yii CSRF + Cloudflare) |

**Description**

The Yii2 Advanced **backend** Sign In UI (“DuqmAdmin”) is reachable anonymously from the public internet. The form exposes `LoginForm[username]` / `LoginForm[password]`, `_csrf-backend`, and Google reCAPTCHA v3 (`render=6LcnG2st…`, action `login`). No evidence of VPN, IP allowlist, Cloudflare Access, or MFA was observed. For an ASVS L2 airport CMS, internet-wide password authentication remains a high-risk surface even with CAPTCHA.

**Evidence**

```
GET /duqumAdmin/site/login → HTTP/2 200
title: Sign In
form action="/duqumAdmin/site/login"
fields: LoginForm[username], LoginForm[password], _csrf-backend, g-recaptcha-response
scripts: yii.js, yii.activeForm.js, recaptcha/api.js?render=6LcnG2st…
cookies: advanced-backend / _csrf-backend ; Secure; HttpOnly; SameSite=Lax
Browser: DuqmAdmin branding + “Protected by reCAPTCHA”
Screenshot: audit-artifacts/DUQM-2026-08-12/screenshots/57ed6.webp
```

**Impact**

Internet-scale credential stuffing/phishing against Duqm Airport CMS administrators; post-auth integrity risk to public content and configuration.

**Reproduction**

1. Open `https://www.duqmairport.co.om/duqumAdmin/site/login` without credentials.
2. Confirm Sign In UI renders with reCAPTCHA notice.
3. Do **not** attempt password guessing (out of scope).

**Remediation**

1. Restrict `/duqumAdmin` and `/backend/web` at the edge (Cloudflare Access / VPN / IP allowlist).
2. Enforce MFA for all admin accounts.
3. Prefer a separate admin hostname not linked from the public site.
4. Keep `Disallow` in `robots.txt` (defense-in-depth only — already present).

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
| **Location** | `POST /duqumAdmin/site/login` (invalid reCAPTCHA token; non-existent username — single probe) |
| **Status** | Open |

**Description**

A single non-destructive login POST with an invalid `g-recaptcha-response` (no password guessing) returns **HTTP 500** with Yii title `Error (#2)` and message “An internal server error occurred.” The error layout still loads `/backend/web/css/site.css`, displays **Version 2.0**, and renders AdminLTE demo sidebar widgets (placeholder “Recent Activity” / “Tasks Progress” content). This confirms backend routing/layout to anonymous attackers and indicates missing graceful handling of failed CAPTCHA validation. **Unchanged vs 2026-08-05.**

**Evidence**

```
POST /duqumAdmin/site/login → HTTP 500
title: Error (#2)
body includes: /backend/web/css/site.css ; "Version 2.0" ; AdminLTE demo widgets
Artifact: audit-artifacts/DUQM-2026-08-12/login-post-error.html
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

### F-003: Content-Security-Policy allows `'unsafe-inline'` scripts/styles

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **CVSS 3.1** | 5.4 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V14.4.3 |
| **WSTG** | WSTG-CONF-02, WSTG-CLNT-03 |
| **Proactive Control** | C5 — Secure configurations |
| **Location** | Response headers on `/`, `/en`, `/ar`, admin login |
| **Status** | Open |

**Description**

CSP is present and useful (`object-src 'none'`, `frame-ancestors 'self'`, constrained `connect-src`), but `script-src` and `style-src` both allow `'unsafe-inline'`, weakening XSS mitigation compared to nonce/`strict-dynamic` policies.

**Evidence**

```
content-security-policy: … script-src 'self' 'unsafe-inline' https://www.googletagmanager.com …;
  style-src 'self' 'unsafe-inline' https://fonts.googleapis.com …;
```

**Impact**

Successful XSS (if introduced via CMS compromise or reflected sink) is harder to contain.

**Remediation**

Migrate inline scripts/styles to nonces or hashes; prefer `strict-dynamic` where compatible; remove `'unsafe-inline'`.

**Verification**

CSP reports/`curl -sI` show no `'unsafe-inline'`; site functions with nonce-based policy.

---

### F-004: `X-Powered-By: PleskLin` technology disclosure

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **CVSS 3.1** | 3.7 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V14.3.3 |
| **WSTG** | WSTG-INFO-08 |
| **Proactive Control** | C5 |
| **Location** | Response headers on HTML/origin responses |
| **Status** | Open |

**Description**

Responses advertise `X-Powered-By: PleskLin`, disclosing the hosting control panel family behind Cloudflare.

**Evidence**

```
HTTP/2 200
server: cloudflare
x-powered-by: PleskLin
```

**Impact**

Aids fingerprinting for Plesk/PHP-targeted scanning (low direct exploitability).

**Remediation**

Disable `X-Powered-By` / equivalent Plesk header injection at the origin.

**Verification**

`curl -sI https://www.duqmairport.co.om/` shows no `X-Powered-By`.

---

### F-005: Public `/backend/web/` path discloses Yii2 Advanced backend layout

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **CVSS 3.1** | 3.7 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V14.5.1 |
| **WSTG** | WSTG-INFO-02, WSTG-CONF-06 |
| **Proactive Control** | C5 |
| **Location** | `GET /backend/web` → 301 `/backend/web/` → 302 `/duqumAdmin/site/login` |
| **Status** | Open |

**Description**

The canonical Yii Advanced `/backend/web/` tree remains publicly reachable and redirects to the admin login, confirming framework layout to anonymous scanners. `robots.txt` already Disallows `/backend/`.

**Evidence**

```
GET /backend/web → 301 Location: /backend/web/
GET /backend/web/ → 302 Location: /duqumAdmin/site/login
GET /backend/web/site/login → 302 Location: /duqumAdmin/site/login
```

**Impact**

Minor reconnaissance aid; expands known admin entry aliases.

**Remediation**

Return 403/404 at Cloudflare for `/backend/*` from the public internet; keep a single hardened admin entry behind Access/VPN.

**Verification**

Public probes to `/backend/web*` no longer redirect to a live login UI.

---

### F-006: Aging AdminLTE 2.4.18 on admin login surface

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 — informational component hygiene |
| **OWASP Top 10** | A06:2021 — Vulnerable and Outdated Components |
| **ASVS** | V14.2.1 |
| **WSTG** | WSTG-INFO-08 |
| **Proactive Control** | C2 — Leverage security frameworks/libraries |
| **Location** | Admin login CDN links `cdnjs.cloudflare.com/ajax/libs/admin-lte/2.4.18/` |
| **Status** | Open |

**Description**

Admin login loads AdminLTE 2.4.18 (confirmed via CDN CSS/JS banner comments) and related legacy assets. Frontend jQuery is current (3.7.1). No specific remote exploit was demonstrated against these assets in this audit.

**Remediation**

Upgrade admin UI stack; pin/SRI CDN assets; monitor NVD for AdminLTE advisories.

---

### F-007: Residual `/ckfinder/SADF.php` path still present (HTTP 403)

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 — blocked; residual hygiene |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V12.5 / V14.3 |
| **WSTG** | WSTG-CONF-05 |
| **Proactive Control** | C5 |
| **Location** | `https://www.duqmairport.co.om/ckfinder/SADF.php` |
| **Status** | Mitigated at edge (confirm deletion) |

**Description**

`/ckfinder/` and `/ckfinder/SADF.php` return clean Plesk **403 Forbidden** pages (no PHP/mysqli leakage). Prior audits associated `SADF.php` with webshell/beacon residue. Blocking is good; confirm the file is deleted from origin, not only WAF-denied. No SADF beacon in admin login HTML this run.

**Evidence**

```
GET /ckfinder/SADF.php → 403 ; title "403 Forbidden" ; no SADF beacon in admin login HTML
```

**Remediation**

Delete residual CKFinder/SADF artifacts from origin disk; keep deny rules.

---

### F-008: Crawler differential — benign variance only (not cloaking)

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 |
| **OWASP Top 10** | n/a (negative finding / SEO integrity check) |
| **WSTG** | WSTG-INFO-01 (recon) |
| **Location** | `/`, `/en`, `/ar`, admin login — Googlebot vs browser |
| **Status** | Cleared — not a cloaking finding |

**Description**

`scripts/crawler-differential.mjs` flagged CONTENT_DIVERGENCE due to raw body hash differences. Normalized comparison (CSRF tokens + CSS `height: N%` + cache-busters) yields **identical hashes** for browser vs Googlebot on all tested URLs; titles match; spam markers absent. **No SEO cloaking confirmed.**

**Evidence**

```
normalized-ua-diff.json: raw_same=false, norm_same=true for /, /en, /ar, /duqumAdmin/site/login
```

---

### F-009: Indexed-spam SERP checks partially limited; on-page + Bing spam terms clean

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 |
| **OWASP Top 10** | n/a (SEO integrity monitoring gap) |
| **Location** | Google/Bing `site:duqmairport.co.om` queries |
| **Status** | Monitoring limitation (Google CAPTCHA); Bing spam-term queries empty |

**Description**

Browser Google queries hit CAPTCHA. Bing `site:duqmairport.co.om KLIK365` and `… casino` returned **0 results**. DDG HTML probes returned 0 result titles with query-term `spamHits` (false positives per methodology). Live page HTML for `/`, `/en`, `/ar` contains no KLIK365/POLA777/slot/judi/casino spam markers. Continue periodic human SERP review.

**Evidence**

Screenshots under `audit-artifacts/DUQM-2026-08-12/screenshots/` (Google CAPTCHA; Bing empty spam queries).

---

### F-010: HSTS present without `includeSubDomains` / `preload`

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **CVSS 3.1** | 3.7 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N` |
| **OWASP Top 10** | A02:2021 — Cryptographic Failures; A05:2021 — Security Misconfiguration |
| **ASVS** | V9.1.1 / V14.4.5 |
| **WSTG** | WSTG-CONF-07 |
| **Proactive Control** | C3 — Secure communications |
| **Location** | `Strict-Transport-Security` response header on www + apex |
| **Status** | Open (delta vs 2026-08-05 report which recorded preload tokens) |

**Description**

All sampled responses in this run return `Strict-Transport-Security: max-age=31536000` only. The `includeSubDomains` and `preload` directives were **not** observed on www or apex. HSTS still forces HTTPS for the host that set the header, but subdomain coverage and preload-list readiness are weaker than a full HSTS preload policy.

**Evidence**

```
curl -sSI https://www.duqmairport.co.om/ | grep -i strict-transport
strict-transport-security: max-age=31536000
(same on https://duqmairport.co.om/ 301 response)
```

**Impact**

Reduced HSTS coverage for any non-www hostnames; weaker browser preload posture for SSL-stripping resistance.

**Remediation**

Set `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload` at Cloudflare/origin once all subdomains support HTTPS; submit/maintain preload eligibility if desired.

**Verification**

`curl -sSI` shows full HSTS directive string on apex and www.

---

## OWASP Top 10 coverage matrix

| ID | Category | Findings | Notes |
|----|----------|----------|-------|
| A01 | Broken Access Control | F-001 | Public admin |
| A02 | Cryptographic Failures | F-010 | TLS 1.3 OK; HSTS incomplete tokens |
| A03 | Injection | — | Soft XSS param not reflected; no SQLi error leak in probes |
| A04 | Insecure Design | — | — |
| A05 | Security Misconfiguration | F-002, F-003, F-004, F-005, F-007 | Headers mostly strong |
| A06 | Vulnerable Components | F-006 | AdminLTE aging |
| A07 | Auth Failures | F-001 | reCAPTCHA present; MFA absent |
| A08 | Integrity Failures | — | CDN without SRI noted under F-006 remediation |
| A09 | Logging/Monitoring | — | Not observable black-box; security.txt present |
| A10 | SSRF | — | No URL-fetch feature tested as injectable |

## ASVS compliance summary

| Level | Controls checked | Passed | Failed / gap |
|-------|------------------|--------|--------------|
| L2 | Session cookie flags, CSRF, TLS/HSTS, headers, admin isolation, error handling, CSP | Cookie flags, CSRF, TLS 1.3, many headers, security.txt | Admin isolation (F-001), error handling (F-002), CSP hardening (F-003), HSTS directives (F-010) |

## Remediation roadmap

| Priority | Finding | Effort | Owner | Target date |
|----------|---------|--------|-------|-------------|
| 1 | F-001 Restrict DuqmAdmin + MFA | M | Airport IT / hosting | ≤ 14 days |
| 2 | F-002 Fix login CAPTCHA/error handling | S | App vendor | ≤ 30 days |
| 3 | F-003 CSP nonce / remove unsafe-inline | M | App vendor | ≤ 30 days |
| 4 | F-005 Block `/backend/*` at edge | S | Cloudflare admin | ≤ 30 days |
| 5 | F-010 Complete HSTS directives | S | Cloudflare admin | ≤ 30 days |
| 6 | F-004 Remove X-Powered-By | S | Plesk admin | Next cycle |
| 7 | F-006/F-007 Component & SADF hygiene | S | App vendor | Next cycle |

## Appendix

### Tools used

- `scripts/crawler-differential.mjs`
- `scripts/spam-site-queries.mjs`
- `scripts/scan.mjs` (skill repo baseline only)
- curl / Python urllib / openssl / dig
- Browser computer-use agent (visual + SERP attempt)

### Limitations

- Production audit-only: no authenticated CMS testing, no destructive payloads, no credential stuffing.
- Google indexed-spam verification blocked by CAPTCHA; Bing spam-term queries used as secondary signal.
- No source code or server filesystem access — `/ckfinder/SADF.php` deletion not confirmed beyond 403.

### Positive observations

- Session/CSRF cookies: Secure + HttpOnly + SameSite=Lax (frontend and backend)
- Strong header set: X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Expect-CT
- `/.well-known/security.txt` published (Expires 2027-07-29)
- `/sec/` and CKFinder paths return clean 403 (no mysqli/path leak)
- No SADF AJAX beacon in admin login HTML
- TRACE method → 405
- TLS 1.3 via Cloudflare; HTTP→HTTPS and apex→www redirects
- No on-page SEO spam; crawler personas share legitimate titles; Bing spam `site:` queries empty

### Delta vs 2026-08-05

| Area | 2026-08-05 | 2026-08-12 |
|------|------------|------------|
| Verdict | CONDITIONAL GO | **CONDITIONAL GO** (stable) |
| F-001 public admin | Open + CAPTCHA/CSRF | Still open |
| F-002 login 500 | Open | Still open (reproduced) |
| CSP unsafe-inline | Open | Still open |
| SEO cloaking | Cleared | Cleared (norm hashes match) |
| On-page spam | Clean | Clean |
| HSTS | Reported with preload tokens | **Only `max-age=31536000` observed** → F-010 |
| Bing spam SERP | CAPTCHA-limited | KLIK365/casino site queries → 0 results |

### Artifact paths

- `SECURITY-AUDIT-DUQM-2026-08-12.md` (this report)
- `SECURITY-AUDIT-FINDINGS-DUQM-2026-08-12.json`
- `audit-artifacts/DUQM-2026-08-12/` (local workspace; gitignored)

---

*Report generated by fable-securityaudit. Standards: OWASP Top 10 2021, API Top 10 2023, ASVS 4.0, WSTG, CVSS 3.1.*
