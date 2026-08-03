# Security Audit Report — MUSCAT

| Field | Value |
|-------|-------|
| **Project** | MUSCAT (Muscat International Airport public portal) |
| **Airport label** | MUSCAT |
| **Auditor** | fable-securityaudit |
| **Date** | 2026-08-03 (Asia/Muscat) |
| **Scope** | Live production audit-only: `https://www.muscatairport.co.om` (+ `/en`, `/ar`, `/musdmin` exposure only) |
| **ASVS Level** | L2 (public airport portal with privileged Yii2 admin CMS) |
| **Detected stacks** | PHP / Yii2 Advanced (frontend + backend), Cloudflare, PleskLin origin |
| **Dynamic testing** | Performed (non-destructive WSTG subset); datacenter curl often Cloudflare-challenged — browser used for origin HTML |

## Executive summary

Muscat International Airport’s public site is live and serves bilingual content (`/en`, `/ar`) from a **Yii2 Advanced** application behind **Cloudflare**, with origin signals of **Plesk** hosting. Transport and browser hardening are comparatively strong for this airport fleet: **TLS 1.3**, **HSTS preload**, a **nonce-based CSP** with `strict-dynamic`, and frontend session/CSRF cookies marked **Secure; HttpOnly; SameSite=Lax**. Browser inspection of the homepage found **no gambling/SEO spam brands**.

The primary concern is the **internet-exposed admin login** at `/musdmin/` (Yii2 backend Sign In with `LoginForm[*]`, `_csrf-backend`, reCAPTCHA, and `yii.js` assets). Related misconfiguration causes **`ERR_TOO_MANY_REDIRECTS`** on `/musdmin` (no trailing slash) and `/backend/web/site/login`, leaking a recursive `/backend/web/site/site/.../login` path. Automated Googlebot-vs-browser cloaking checks from this network were **inconclusive** (both personas challenged); an origin-reachable path showed **no spam differential**. Indexed-spam SERP checks were **CAPTCHA-blocked**; DDG `spamHits` with zero titles are treated as **false positives**.

**Verdict: CONDITIONAL GO** — no Critical findings; one High (public admin) has interim bot/CAPTCHA mitigations but must be network-restricted and MFA-hardened within 14 days for ASVS L2.

## Verdict

| | |
|---|---|
| **Production readiness** | **CONDITIONAL GO** |
| **Rationale** | No Critical open. High F-001 (public `/musdmin/` admin) is partially mitigated by Cloudflare managed challenges and login reCAPTCHA/CSRF, but lacks VPN/IP allowlist/MFA evidence required for airport CMS ASVS L2. Medium F-002 (redirect loop / backend path disclosure) and Low disclosures remain. No confirmed SEO cloaking or on-site spam. |
| **Blockers (must fix for unconditional GO)** | F-001 (and fix F-002 routing) |
| **Recommended fix timeline** | High: ≤ 14 days; Medium: ≤ 30 days; Low/Info: next hardening cycle |

### Go / no-go rubric applied

- [x] No open Critical findings
- [x] No open High findings **without** mitigations (CONDITIONAL GO: F-001 mitigated by CF + reCAPTCHA; fix ≤ 14 days required)
- [ ] ASVS L2 controls fully verified — **gaps** on admin network isolation / MFA
- [x] Dynamic testing performed or limitation documented

## Threat model summary

| Item | Assessment |
|------|------------|
| **Purpose** | Public airport information: flights, services, shopping/dining, media, bilingual UX |
| **Data** | Public content; possible PII via contact/forms (not fully exercised); admin credentials; analytics |
| **Actors** | Anonymous internet, automated bots/scrapers, credential stuffers, authenticated admins |
| **Trust boundaries** | Browser → Cloudflare → PHP/Yii (Plesk) → DB/files; third parties: Google Maps, Google Analytics (UA-123318937-2), reCAPTCHA, jsDelivr/jQuery CDN |
| **ASVS** | **L2** — public national airport portal + privileged CMS |
| **Severity scoping** | Public admin prioritized; no credentialed admin interior testing (auth guessing out of scope) |
| **Limitations** | Black-box live only; no source/repo access; CF challenges limit headless coverage; Search Console not available |

## Attack surface

| Surface | Location | Auth | Notes |
|---------|----------|------|-------|
| Public home | `/` | None | Title: Muscat International Airport \| Flights, Services & Travel |
| English | `/en` | None | Functional |
| Arabic | `/ar` | None | RTL localized |
| Admin alias | `/musdmin/` | Login + reCAPTCHA | **Public Sign In** (Yii backend) |
| Admin alias (no slash) | `/musdmin` | — | Redirect loop → `/backend/web/site/.../login` |
| Backend path | `/backend/web/site/login` | — | Redirect loop / structure leak |
| Robots | `/robots.txt` | None | `Allow: /` (cached HIT) |
| security.txt | `/.well-known/security.txt` | None | HTTP 404 (returns Yii layout — useful for header/HTML analysis) |
| Favicon/static | `/favicon.ico` | None | Origin headers visible (PleskLin) |

## Phase 0 — Recon / stack detection

| Signal | Evidence |
|--------|----------|
| CDN/WAF | `server: cloudflare`; `cf-mitigated: challenge` on many headless GETs; `cdn-cgi/trace` shows TLSv1.3, colo IAD |
| Origin platform | `x-powered-by: PleskLin` on `/robots.txt`, `/favicon.ico` |
| Framework | Cookies `advanced-frontend`, `_csrf-frontend`; meta `csrf-param` / `csrf-token`; admin assets `yii.js`, `yii.activeForm.js`; path `/backend/web/` → **Yii2 Advanced** |
| Frontend libs | jQuery 3.7.1, Bootstrap 5.1.3, Google Maps JS API, GTM/gtag UA-123318937-2 |
| TLS cert | CN `muscatairport.co.om`, SAN `*.muscatairport.co.om`, issuer Google Trust Services WE1; notBefore 2026-07-16, notAfter 2026-10-15 |
| DNS | Cloudflare anycast `104.21.58.201`, `172.67.164.90` (+ AAAA) |

## Scan summary (Phase 2)

| Scan | Tool | Result |
|------|------|--------|
| Crawler differential | `node scripts/crawler-differential.mjs` on `/`, `/en`, `/ar`, `/musdmin` | All personas **challenged** → `BOTH_CHALLENGED` (inconclusive for cloaking). Artifact: `audit-artifacts/crawler-differential-*.json` |
| Origin UA compare | Manual fetch `/.well-known/security.txt` as browser + Googlebot | Both HTTP 404, same body length, **spam=false**, CSRF present |
| Indexed-spam helper | `node scripts/spam-site-queries.mjs muscatairport.co.om` | Manual Google/Bing URLs emitted; DDG probes status 202, **0 titles**; query-echo `spamHits` = false positives |
| Baseline repo scan | `scripts/scan.mjs` | N/A to live target (skill repo only) |
| Browser dynamic | Computer-use agent | Homepage/en/ar clean; `/musdmin/` login renders; `/musdmin` redirect loop |

## Findings

### Summary

| Severity | Count |
|----------|-------|
| Critical | 0 |
| High | 1 |
| Medium | 1 |
| Low | 2 |
| Info | 4 |

---

### F-001: Yii2 admin login publicly exposed at `/musdmin/`

| Field | Value |
|-------|-------|
| **Severity** | High |
| **CVSS 3.1** | 7.5 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| **OWASP Top 10** | A01:2021 — Broken Access Control; A07:2021 — Identification and Authentication Failures |
| **API Top 10** | n/a |
| **ASVS** | V2.1 / V4.1 / V14.4.3 (admin interface isolation) |
| **WSTG** | WSTG-CONF-06, WSTG-ATHN-04 |
| **Proactive Control** | C1 — Access control; C7 — Authenticate correctly |
| **Location** | `https://www.muscatairport.co.om/musdmin/` |
| **Status** | Open (interim mitigations: Cloudflare challenge + reCAPTCHA + CSRF) |

**Description**

The Yii2 Advanced **backend** Sign In UI is reachable anonymously from the public internet via `/musdmin/` (trailing slash). The form exposes standard Yii `LoginForm[username]` / `LoginForm[password]` fields, `_csrf-backend`, reCAPTCHA, and Yii asset paths. No evidence of VPN, IP allowlist, Cloudflare Access, or MFA was observed. For an ASVS L2 airport CMS, internet-wide password authentication remains a high-risk surface even with CAPTCHA.

**Evidence**

Browser inspection (2026-08-03):

- URL: `https://www.muscatairport.co.om/musdmin/`
- Title: **Sign In**
- Fields: `LoginForm[username]`, `LoginForm[password]`, hidden `_csrf-backend`
- Scripts: `yii.js`, `yii.activeForm.js`
- Control present: Google reCAPTCHA (credentials not submitted — exposure-only)

**Impact**

Internet-scale credential stuffing/phishing against Muscat Airport CMS administrators; post-auth integrity risk to public content and configuration.

**Reproduction**

1. Open `https://www.muscatairport.co.om/musdmin/` without credentials.
2. Confirm Sign In UI renders.
3. Do **not** attempt password guessing (out of scope).

**Remediation**

1. Restrict `/musdmin` and `/backend/web` at the edge (Cloudflare Access / VPN / IP allowlist).
2. Enforce MFA for all admin accounts.
3. Prefer a separate admin hostname not linked from the public site.
4. `Disallow` admin paths in `robots.txt` (defense-in-depth only).

**Verification**

Unauthenticated public requests receive 403/404 at the edge; admin reachable only via approved identity; MFA enrollment verified.

---

### F-002: Admin path redirect loop discloses Yii2 Advanced backend structure

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **CVSS 3.1** | 5.3 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V14.3.2, V14.5.1 |
| **WSTG** | WSTG-ERROR-01, WSTG-CONF-06 |
| **Proactive Control** | C5 — Secure configuration; C10 — Handle errors safely |
| **Location** | `GET /musdmin`, `GET /backend/web/site/login` |
| **Status** | Open |

**Description**

Visiting `/musdmin` without a trailing slash (and direct `/backend/web/site/login`) triggers a browser **`ERR_TOO_MANY_REDIRECTS`** loop. The address bar expands to a long recursive path under `/backend/web/site/site/site/.../login`, confirming Yii2 Advanced backend layout and login routing to any anonymous visitor.

**Evidence**

Screenshot `audit-artifacts/screenshots/0a1f4.webp` — Chrome error:

```
www.muscatairport.co.om redirected you too many times.
ERR_TOO_MANY_REDIRECTS
URL pattern: /backend/web/site/site/site/.../login
```

**Impact**

Information disclosure aiding targeted attacks; degraded availability of alternate admin entry points.

**Reproduction**

1. Visit `https://www.muscatairport.co.om/musdmin` (no trailing slash).
2. Observe redirect loop and `/backend/web/` path in the URL bar.
3. Compare with `/musdmin/` which serves the login form.

**Remediation**

Fix Yii `urlManager` / `baseUrl` / `hostInfo` for the backend web app; return 403/404 at Cloudflare for `/backend/web/*` from the public internet; keep a single hardened admin entry.

**Verification**

`/musdmin` and `/backend/web/*` no longer loop; public probes do not reveal nested `/backend/web/site` chains.

---

### F-003: `X-Powered-By: PleskLin` technology disclosure

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **CVSS 3.1** | 3.7 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V14.3.3 |
| **WSTG** | WSTG-INFO-08 |
| **Proactive Control** | C5 |
| **Location** | Headers on cacheable origin responses (e.g. `/robots.txt`, `/favicon.ico`) |
| **Status** | Open |

**Description**

Origin responses advertise `X-Powered-By: PleskLin`, disclosing the hosting control panel family behind Cloudflare.

**Evidence**

```
HTTP/2 200
server: cloudflare
x-powered-by: PleskLin
strict-transport-security: max-age=31536000; includeSubDomains; preload
```

**Impact**

Aids fingerprinting for Plesk/PHP-targeted scanning (low direct exploitability).

**Remediation**

Disable `X-Powered-By` / equivalent Plesk header injection at the origin.

**Verification**

`curl -sI https://www.muscatairport.co.om/robots.txt` shows no `X-Powered-By`.

---

### F-004: Google Maps JavaScript API key embedded in public HTML

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **CVSS 3.1** | 3.7 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V14.2.1 |
| **WSTG** | WSTG-CONF-05 |
| **Proactive Control** | C5 |
| **Location** | Frontend layout HTML → `maps.googleapis.com/maps/api/js?...&key=` |
| **Status** | Open |

**Description**

A Google Maps JavaScript API key is present in public HTML (expected for client Maps embeds). Risk depends on Google Cloud key restrictions; unrestricted keys enable quota/billing abuse.

**Evidence**

Origin Yii 404 layout (`/.well-known/security.txt`) includes Maps script with key prefix `AIzaSyD5Ucvp…` (full key not repeated here).

**Impact**

Potential third-party quota/billing abuse if API/referrer restrictions are absent.

**Remediation**

Restrict the key to Maps JavaScript API and HTTP referrers for `muscatairport.co.om` / `www.muscatairport.co.om`; enable quota alerts.

**Verification**

Google Cloud Console shows referrer + API restrictions; unauthorized referrers denied.

---

### F-005: `robots.txt` allows full site crawl with no admin `Disallow`

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 — informational |
| **OWASP Top 10** | A05:2021 |
| **ASVS** | V14.4.3 |
| **WSTG** | WSTG-INFO-01 |
| **Proactive Control** | C5 |
| **Location** | `https://www.muscatairport.co.om/robots.txt` |
| **Status** | Open |

**Description / Evidence**

```
User-agent: *
Allow: /
```

No `Disallow` for `/musdmin` or `/backend`.

**Remediation**

Add `Disallow` rules for admin paths; **do not** rely on robots as access control (pair with F-001 edge deny).

---

### F-006: Missing RFC 9116 `security.txt`

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 — informational |
| **OWASP Top 10** | A05:2021 |
| **WSTG** | WSTG-INFO-02 |
| **Proactive Control** | C9 |
| **Location** | `GET /.well-known/security.txt` → HTTP 404 |
| **Status** | Open |

**Remediation**

Publish `security.txt` with contact, expires, and preferred languages.

---

### F-007: Crawler differential inconclusive from datacenter IPs (Cloudflare challenge)

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **Status** | Accepted (limitation) |
| **WSTG** | WSTG-INFO-02 |
| **Location** | `scripts/crawler-differential.mjs` |

**Evidence**

For `/`, `/en`, `/ar`, `/musdmin`: browser, Googlebot, Googlebot-smart, and Bingbot all received HTTP 403 with `cf-mitigated: challenge` and title `Just a moment...` → tool findings `BOTH_CHALLENGED`.

Supplemental: browser vs Googlebot on `/.well-known/security.txt` both returned HTTP 404, identical length, `spam=false`.

**Notes**

Browser homepage review found no cloaked spam content. Residual cloaking risk cannot be fully cleared from this egress alone.

---

### F-008: Indexed-spam SERP verification incomplete (search-engine CAPTCHA)

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **Status** | Open (owner verification recommended) |
| **Location** | Google/Bing `site:` queries; `scripts/spam-site-queries.mjs` |

**Evidence**

- Browser Google/Bing searches hit CAPTCHA/Turnstile.
- DDG HTML probes: HTTP 202, **0 result titles**; `spamHits` for terms present in the query string only → **false positives**.
- Live site HTML/browser: **no** KLIK365 / POLA777 / slot / judi spam brands observed.

**Remediation**

Verify coverage and removals in Google Search Console; re-run `site:muscatairport.co.om` spam queries from an authenticated analyst session.

---

## OWASP Top 10 coverage matrix

| ID | Category | Findings | Notes |
|----|----------|----------|-------|
| A01 | Broken Access Control | F-001 | Public admin surface |
| A02 | Cryptographic Failures | — | TLS 1.3 / HSTS strong |
| A03 | Injection | — | No destructive injection tests on prod; flight search not fuzzed |
| A04 | Insecure Design | — | Threat model L2 recorded |
| A05 | Security Misconfiguration | F-002–F-006 | Headers/stack/robots/security.txt |
| A06 | Vulnerable Components | — | No public version banner for Yii core; jQuery 3.7.1 observed |
| A07 | Auth Failures | F-001 | Admin auth exposure (reCAPTCHA positive) |
| A08 | Integrity Failures | — | No unexplained obfuscated PHP observed (unlike some sibling portals) |
| A09 | Logging/Monitoring | F-006, F-008 | Disclosure channel / GSC follow-up |
| A10 | SSRF | — | No URL-fetch features tested |

## ASVS compliance summary (L2 — sampled)

| Area | Result |
|------|--------|
| V2 Auth | Partial — admin CAPTCHA/CSRF yes; MFA/network isolation **fail** |
| V3 Session | Pass on sampled frontend cookies (Secure/HttpOnly/SameSite=Lax) |
| V5 Validation | Not fully tested (prod constraints) |
| V14 Configuration | Partial — strong CSP/HSTS; admin exposure & Plesk header fail |

| Level | Controls checked (sample) | Passed | Failed / gap |
|-------|---------------------------|--------|--------------|
| L2 | Headers, cookies, TLS, admin exposure, cloaking/spam, robots | HSTS, CSP, cookie flags, TLS | Admin isolation (F-001), redirect disclosure (F-002) |

## Remediation roadmap

| Priority | Finding | Effort | Owner | Target |
|----------|---------|--------|-------|--------|
| 1 | F-001 Public `/musdmin/` admin | M — Cloudflare Access / VPN + MFA | Airport IT / WAF | ≤ 14 days |
| 2 | F-002 Redirect loop / `/backend/web` leak | S–M — Yii URL config + edge deny | App vendor | ≤ 30 days |
| 3 | F-003 Remove `X-Powered-By` | S | Hosting | Next change window |
| 3 | F-004 Restrict Maps API key | S | Cloud owners | Next change window |
| 4 | F-005/F-006 robots + security.txt | S | Web ops | Backlog |
| 4 | F-008 GSC spam verification | S | SEO/security | ≤ 30 days |

## Appendix

### Tools used

- `scripts/crawler-differential.mjs`
- `scripts/spam-site-queries.mjs`
- `scripts/scan.mjs` (repo baseline only)
- `curl`, `openssl`
- Browser computer-use inspection (screenshots under `audit-artifacts/screenshots/`)

### Positive observations

- HSTS `max-age=31536000; includeSubDomains; preload`
- CSP with per-response nonces and `strict-dynamic` (stronger than several sibling airport portals audited recently)
- Frontend cookies: `Secure; HttpOnly; SameSite=Lax`
- HTTP → HTTPS 301
- TLS 1.3 with modern AEAD cipher
- Admin login CSRF + reCAPTCHA
- No on-page SEO spam brands in browser review
- No obfuscated PHP beacon observed on admin login (contrast with some related Oman Airports properties)

### Limitations

- Headless/datacenter clients frequently receive Cloudflare managed challenges → incomplete automated HTML differential on primary URLs
- No authenticated admin testing; no credential guessing; no destructive payloads
- Google/Bing SERP spam confirmation blocked by CAPTCHA
- Wayback CDX rate-limited (429/503) during this run
- Black-box only — no application source or composer.lock review (A06 depth limited)

### Evidence index

| Artifact | Path |
|----------|------|
| Crawler differential JSON | `audit-artifacts/crawler-differential-*.json` |
| Spam query JSON | `audit-artifacts/spam-site-queries-muscatairport.co.om-*.json` |
| Browser notes | `audit-artifacts/browser-notes.md` |
| Admin redirect screenshot | `audit-artifacts/screenshots/0a1f4.webp` |
| Homepage / language screenshots | `audit-artifacts/screenshots/*.webp` |
| Machine-readable findings | `SECURITY-AUDIT-FINDINGS-MUSCAT-2026-08-03.json` |

---

*Report generated by fable-securityaudit for airport label **MUSCAT**. Standards: OWASP Top 10 2021, API Top 10 2023, ASVS 4.0, WSTG, CVSS 3.1, Proactive Controls v3. Audit-only — no production changes made.*
