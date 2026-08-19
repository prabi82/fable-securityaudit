# Security Audit Report — DUQM

| Field | Value |
|-------|-------|
| **Project** | DUQM (Duqm Airport public portal) |
| **Airport label** | DUQM |
| **Auditor** | fable-securityaudit |
| **Date** | 2026-08-19 (Asia/Muscat) |
| **Scope** | Live production audit-only: `https://www.duqmairport.co.om` (+ `/en`, `/ar`, public `/duqumAdmin` exposure only — no credential guessing) |
| **ASVS Level** | L2 (public airport portal with privileged Yii2 admin CMS) |
| **Detected stacks** | PHP / Yii2 Advanced (frontend + backend), Cloudflare, PleskLin origin |
| **Dynamic testing** | Performed (non-destructive WSTG subset on production) |
| **Prior audit** | 2026-08-12 (CONDITIONAL GO) — scheduled re-validation |

## Executive summary

Duqm Airport’s public site remained reachable on 2026-08-19 and continues to serve bilingual content (`/`, `/en`, `/ar`) from a **Yii2 Advanced** application behind **Cloudflare**, with origin signals of **Plesk** (`X-Powered-By: PleskLin`). Transport is **TLS 1.3** with HSTS `max-age=31536000` only (still **without** `includeSubDomains` / `preload`). Frontend/backend session and CSRF cookies remain **Secure; HttpOnly; SameSite=Lax**. Live HTML and browser review found **no gambling/SEO spam brands**. Prior Highs from earlier 2026-07-29 observations (SADF AJAX beacon on login, `/sec/` mysqli/path leak, missing cookie flags) remain **mitigated**.

Open risks are **stable versus 2026-08-12**: the **internet-exposed DuqmAdmin login** at `/duqumAdmin/site/login` (reCAPTCHA v3 + CSRF; no VPN/IP allowlist/MFA evidence), **HTTP 500** Yii `Error (#2)` disclosure on invalid login POST, and CSP `'unsafe-inline'`. Googlebot-vs-browser body hashes diverge only on CSRF tokens / benign CSS `height: N%` — after normalization **identical** on `/`, `/en`, `/ar`, and admin login (not SEO cloaking). Google SERP checks were **CAPTCHA-blocked**; Bing HTML for spam-term `site:` queries showed **no results** for the target domain; on-page HTML is clean.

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
| Crawler differential | `node scripts/crawler-differential.mjs` on `/`, `/en`, `/ar`, `/duqumAdmin/site/login` | Titles identical across personas; `spam=false`; raw hash divergence only (see F-008). Artifacts under `audit-artifacts/DUQM-2026-08-19/` |
| Normalized UA compare | Manual Python normalize (CSRF + `height: N%` + cache-busters) | **norm hashes identical** browser vs Googlebot on all four URLs — not cloaking |
| Indexed-spam helper | `node scripts/spam-site-queries.mjs duqmairport.co.om` | Manual Google/Bing URLs emitted; DDG 0 titles + query-echo `spamHits` = **false positives** |
| Browser SERP | Computer-use agent | Google CAPTCHA blocked; homepage/en/ar clean; admin login confirmed; Bing HTML `site:` + spam terms → **no results** for duqmairport (see F-009) |
| Baseline repo scan | `scripts/scan.mjs` | N/A to live target (skill repo only; self-hits on scanner patterns) |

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

The Yii2 Advanced **backend** Sign In UI (“DuqmAdmin”) is reachable anonymously from the public internet. The form exposes `LoginForm[username]` / `LoginForm[password]`, `_csrf-backend`, and Google reCAPTCHA v3 (`render=6LcnG2st…`, action `login`). No evidence of VPN, IP allowlist, Cloudflare Access, or MFA was observed. For an ASVS L2 airport CMS, internet-wide password authentication remains a high-risk surface even with CAPTCHA. **Unchanged vs 2026-08-12.**

**Evidence**

```
GET /duqumAdmin/site/login → HTTP/2 200
title: Sign In
form action="/duqumAdmin/site/login"
fields: LoginForm[username], LoginForm[password], _csrf-backend, g-recaptcha-response
scripts: yii.js, yii.activeForm.js, recaptcha/api.js?render=6LcnG2st…
cookies: advanced-backend / _csrf-backend ; Secure; HttpOnly; SameSite=Lax
Browser: DuqmAdmin branding + “Protected by reCAPTCHA”
Screenshot: audit-artifacts/DUQM-2026-08-19/screenshots/admin-login.webp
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

A single non-destructive login POST with an invalid `g-recaptcha-response` (no password guessing) returns **HTTP 500** with Yii title `Error (#2)` and message “An internal server error occurred.” The error layout still loads `/backend/web/css/site.css` and displays **Version 2.0** with AdminLTE assets. This confirms backend routing/layout to anonymous attackers and indicates missing graceful handling of failed CAPTCHA validation. **Unchanged vs 2026-08-12.**

**Evidence**

```
POST /duqumAdmin/site/login → HTTP/2 500
title: Error (#2)
body includes: href="https://www.duqmairport.co.om/backend/web/css/site.css"
               <h1>Error (#2)</h1>
               An internal server error occurred.
               Version 2.0 ; AdminLTE 2.4.18 assets
Artifact: audit-artifacts/DUQM-2026-08-19/admin-post.html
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
| **Location** | `GET /backend/web/` → admin Sign In (HTTP 200) |
| **Status** | Open |

**Description**

The canonical Yii Advanced `/backend/web/` tree remains publicly reachable and serves/redirects to the admin login, confirming framework layout to anonymous scanners. `robots.txt` already Disallows `/backend/`.

**Evidence**

```
GET /backend/web/ → HTTP 200 title "Sign In" (same DuqmAdmin login surface)
robots.txt: Disallow: /backend/
```

**Impact**

Minor reconnaissance aid confirming Yii2 Advanced backend URL layout.

**Remediation**

Block `/backend/` at the edge for unauthenticated internet clients; keep admin only on restricted paths/hosts.

**Verification**

Public `GET /backend/web/` returns 403/404 at the CDN/WAF.

---

### F-006: Aging AdminLTE 2.4.18 on admin login surface

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **CVSS 3.1** | 3.1 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N` |
| **OWASP Top 10** | A06:2021 — Vulnerable and Outdated Components |
| **ASVS** | V14.2.1 |
| **WSTG** | WSTG-INFO-02 |
| **Proactive Control** | C2 |
| **Location** | Admin login CDN assets (`cdnjs …/admin-lte/2.4.18/…`) |
| **Status** | Open |

**Description**

Admin login loads AdminLTE **2.4.18** from cdnjs. While not a direct RCE by itself on a login form, the stack is aging and increases risk if post-auth CMS UI shares the same base.

**Evidence**

```
link href="https://cdnjs.cloudflare.com/ajax/libs/admin-lte/2.4.18/css/AdminLTE.min.css"
script src="https://cdnjs.cloudflare.com/ajax/libs/admin-lte/2.4.18/js/adminlte.min.js"
```

**Impact**

Outdated UI framework may carry known XSS/DOM issues if used beyond the login shell.

**Remediation**

Upgrade AdminLTE (or replace) on a maintained major; inventory other frontend CDN pins.

**Verification**

Admin assets reference a currently supported AdminLTE release; dependency review recorded.

---

### F-007: Residual `/ckfinder/SADF.php` path still present (HTTP 403)

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 — informational |
| **OWASP Top 10** | A05:2021 (historical webshell path naming) |
| **ASVS** | V14.5.1 |
| **WSTG** | WSTG-CONF-05 |
| **Proactive Control** | C5 |
| **Location** | `GET /ckfinder/SADF.php` → 403 |
| **Status** | Residual / mitigated execution |

**Description**

The historically concerning `/ckfinder/SADF.php` path still exists in routing/filesystem visibility but returns a clean **403 Forbidden** (Plesk error page) with no beacon/content execution observed on the login page. Treat as residual path hygiene, not active compromise.

**Evidence**

```
GET /ckfinder/SADF.php → HTTP 403 title "403 Forbidden"
GET /ckfinder/ → HTTP 403
No SADF AJAX beacon on /duqumAdmin/site/login HTML
```

**Impact**

Path name may attract scanners; current response does not execute payload.

**Remediation**

Remove unused ckfinder/SADF artifacts from the origin if no longer required; keep edge deny rules.

**Verification**

Path returns 404 after removal, or remains hard-denied with no PHP execution.

---

### F-008: Crawler differential — benign variance only (not cloaking)

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 — informational (negative finding) |
| **OWASP Top 10** | A05:2021 (integrity / SEO integrity monitoring) |
| **WSTG** | WSTG-INFO-02 |
| **Location** | `/`, `/en`, `/ar`, `/duqumAdmin/site/login` |
| **Status** | Cleared — not cloaking |

**Description**

`scripts/crawler-differential.mjs` flagged raw body-hash divergence between browser and Googlebot personas. Titles, status codes, byte lengths, and `spam=false` matched. After normalizing CSRF tokens, CSS `height: N%`, and cache-buster query params, **normalized SHA-256 hashes were identical** for browser vs Googlebot on all four URLs. No Googlebot-only spam content observed.

**Evidence**

```
crawler-differential: titles identical; spamHit=false; challenge=false
normalized-ua-compare.json: norm_match=true on /, /en, /ar, admin login
```

**Impact**

None for SEO cloaking; residual monitoring recommended on future runs.

**Remediation**

None required for cloaking. Continue scheduled differentials with normalization.

---

### F-009: Indexed-spam SERP checks partially limited; on-page + Bing spam terms clean

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 — informational |
| **OWASP Top 10** | A04:2021 / integrity monitoring (indexed spam risk) |
| **Location** | Public HTML + search engines for `duqmairport.co.om` |
| **Status** | On-page clean; Google SERP incomplete |

**Description**

On-page HTML for `/`, `/en`, `/ar`, and admin login contained **no** KLIK365/POLA777/gacor/judi/casino spam brands. `spam-site-queries.mjs` DDG probes produced query-echo false positives with zero result titles. Interactive Google `site:` searches hit CAPTCHA. Bing HTML fetches for `site:duqmairport.co.om` + `"KLIK365"` / `"POLA777"` / `casino` reported **no results** for the target (no duqmairport result URLs in spam-term queries). Browser review confirmed legitimate airport pages.

**Evidence**

```
On-page rg: no KLIK365|POLA777|gacor|judi|casino hits on home/en/ar/admin
Bing HTML: "There are no results" for site:duqmairport.co.om "KLIK365" / "POLA777" / casino
Google: CAPTCHA blocked
Browser screenshots: homepage + admin login clean
```

**Impact**

No confirmed indexed-spam incident this run; Google ranking visibility not fully verified due to CAPTCHA.

**Remediation**

Owners should periodically review Google Search Console for spam URLs; keep CMS credentials/admin isolation strong (ties to F-001).

---

### F-010: HSTS present without `includeSubDomains` / `preload`

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **CVSS 3.1** | 3.7 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N` |
| **OWASP Top 10** | A02:2021 — Cryptographic Failures; A05:2021 |
| **ASVS** | V9.1.1 / V14.4.5 |
| **WSTG** | WSTG-CONF-07 |
| **Proactive Control** | C8 |
| **Location** | `Strict-Transport-Security` response header |
| **Status** | Open |

**Description**

HSTS is enabled with a strong max-age, but the header observed this run is only `max-age=31536000` — **without** `includeSubDomains` or `preload`. Same observation as 2026-08-12 (delta from some earlier reports that noted preload tokens).

**Evidence**

```
strict-transport-security: max-age=31536000
```

**Impact**

Subdomains not covered by HSTS policy; not eligible for browser preload lists.

**Remediation**

After confirming all subdomains support HTTPS: set `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload` and submit to hstspreload.org if desired.

**Verification**

`curl -sSI https://www.duqmairport.co.om/` shows `includeSubDomains` (and `preload` if intended).

---

## OWASP Top 10 coverage matrix

| ID | Category | Findings | Notes |
|----|----------|----------|-------|
| A01 | Broken Access Control | F-001 | Public admin |
| A02 | Cryptographic Failures | F-010 | HSTS scope |
| A03 | Injection | — | No confirmed SQLi/XSS on public probes; search returned 404 |
| A04 | Insecure Design | F-009 | Spam/integrity monitoring |
| A05 | Security Misconfiguration | F-002, F-003, F-004, F-005, F-007 | Errors, CSP, headers, paths |
| A06 | Vulnerable Components | F-006 | AdminLTE 2.4.18 |
| A07 | Auth Failures | F-001 | Public password login |
| A08 | Integrity Failures | F-008 | Cloaking check cleared |
| A09 | Logging/Monitoring | — | Not observable black-box |
| A10 | SSRF | — | No URL-fetch feature tested |

## ASVS compliance summary

| Level | Controls checked | Passed | Failed / gaps |
|-------|------------------|--------|----------------|
| L2 | Session cookie flags, TLS, CSRF on forms, security.txt, robots disallow, headers baseline, admin isolation, error handling | Cookie flags; TLS 1.3; CSRF present; many headers present | Admin not network-isolated (F-001); verbose auth errors (F-002); CSP unsafe-inline (F-003); HSTS incomplete (F-010) |

## Remediation roadmap

| Priority | Finding | Effort | Owner | Target date |
|----------|---------|--------|-------|-------------|
| 1 | F-001 public DuqmAdmin — edge allowlist + MFA | Medium | Airport IT / WAF | ≤ 14 days |
| 2 | F-002 login 500 disclosure | Low | App team | ≤ 30 days |
| 3 | F-003 CSP remove unsafe-inline | Medium | App/frontend | ≤ 30 days |
| 4 | F-005 / F-004 path & Plesk header hardening | Low | Hosting | Next cycle |
| 5 | F-010 HSTS includeSubDomains/preload | Low | WAF/CDN | Next cycle |
| 6 | F-006 AdminLTE upgrade | Medium | App team | Next cycle |
| 7 | F-007 remove residual SADF path | Low | Hosting | Next cycle |

## Comparison vs prior audit (2026-08-12)

| Area | 2026-08-12 | 2026-08-19 |
|------|------------|------------|
| Verdict | CONDITIONAL GO | **CONDITIONAL GO** (stable) |
| F-001 public admin | Open (mitigated) | Open (mitigated) — stable |
| F-002 login 500 | Open | Open — stable |
| F-003 CSP unsafe-inline | Open | Open — stable |
| F-010 HSTS tokens | max-age only | max-age only — stable |
| Cloaking | Cleared (norm match) | Cleared (norm match) |
| Spam | On-page clean; Bing empty; Google CAPTCHA | Same pattern |
| `/sec/`, SADF beacon | 403 / mitigated | 403 / mitigated |

## Appendix

### Tools used

- `scripts/crawler-differential.mjs`
- `scripts/spam-site-queries.mjs`
- `scripts/scan.mjs` (skill-repo baseline only)
- `curl`, OpenSSL, manual UA normalization
- Browser computer-use agent (screenshots + SERP attempts)

### Limitations

- Production audit-only: no credential guessing, no destructive tests, no authenticated CMS interior.
- No application source code.
- Google SERP CAPTCHA limited indexed-spam verification; Bing HTML + on-page checks used as compensating evidence.
- Rate limiting / account lockout not exhaustively tested (would require repeated auth attempts).

### Positive observations

- TLS 1.3 via Cloudflare; HTTP→HTTPS and apex→www redirects
- Session/CSRF cookies: Secure + HttpOnly + SameSite=Lax
- Broad security header set (XFO, nosniff, Referrer-Policy, Permissions-Policy, Expect-CT)
- `security.txt` present with expiry 2027-07-29
- `/sec/` and `/ckfinder/SADF.php` return clean 403 (no mysqli/path leak)
- TRACE method returns 405
- reCAPTCHA v3 + Yii CSRF on admin login
- No on-page SEO spam; cloaking differential cleared after normalization

---

*Report generated by fable-securityaudit. Standards: OWASP Top 10 2021, API Top 10 2023, ASVS 4.0, WSTG, CVSS 3.1.*
