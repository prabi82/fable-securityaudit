# Security Audit Report — MUSCAT

| Field | Value |
|-------|-------|
| **Project** | MUSCAT (Muscat International Airport public portal) |
| **Airport label** | MUSCAT |
| **Auditor** | fable-securityaudit |
| **Date** | 2026-08-10 (Asia/Muscat) |
| **Scope** | Live production audit-only: `https://www.muscatairport.co.om` (+ `/en`, `/ar`, `/musdmin` exposure only) |
| **ASVS Level** | L2 (public airport portal; privileged CMS assumed if present) |
| **Detected stacks** | PHP / Yii2 Advanced (frontend signals), Cloudflare, PleskLin origin |
| **Dynamic testing** | Performed (non-destructive WSTG subset); datacenter curl often Cloudflare-challenged — browser used for origin HTML |
| **Prior audit** | `SECURITY-AUDIT-MUSCAT-2026-08-03.md` (CONDITIONAL GO — public `/musdmin/` admin) |

## Executive summary

Muscat International Airport’s public site remains live and serves bilingual content (`/en`, `/ar`) from a **Yii2-style** PHP application behind **Cloudflare**, with origin signals of **Plesk** hosting (`X-Powered-By: PleskLin`). Transport and browser hardening remain solid: **TLS 1.3**, HSTS (`max-age=31536000`), a **nonce-based CSP** with `strict-dynamic` on origin HTML, and frontend session/CSRF cookies marked **Secure; HttpOnly; SameSite=Lax**. Browser inspection of `/`, `/en`, and `/ar` found **no gambling/SEO spam brands**.

Compared with the 2026-08-03 audit, the previously **High** internet-exposed admin Sign In at `/musdmin/` is **no longer rendered**. Browser evidence shows Yii-style **Not Found (#404)** for `/musdmin/`, `/musdmin` (no trailing slash), and `/backend/web/site/login`, with **no** `LoginForm[*]`, `_csrf-backend`, reCAPTCHA, `yii.js`, or redirect loop to recursive `/backend/web/site/.../login`. `robots.txt` now `Disallow`s `/musdmin/` (and other sensitive paths) and advertises a sitemap — an improvement over the prior `Allow: /` only file.

Residual issues are **Low/Info**: technology disclosure, public Maps API key, HSTS lacking `includeSubDomains; preload` (weaker than the prior observed header), missing `security.txt`, and incomplete automated cloaking/SERP coverage due to Cloudflare/search CAPTCHAs. Origin-reachable Googlebot-vs-browser comparison on `/.well-known/security.txt` showed **no spam differential** (hash differences are per-request CSRF/nonce noise).

**Verdict: GO** — no Critical or High findings open on the sampled public surface; prior High admin exposure appears remediated. Continue monitoring for admin relocation and complete Search Console spam reviews.

## Verdict

| | |
|---|---|
| **Production readiness** | **GO** |
| **Rationale** | No Critical or High open. Prior High F-001 (public `/musdmin/` Yii Sign In) and Medium F-002 (admin redirect-loop /backend path disclosure) are **not reproduced** on 2026-08-10 (404 / no loop). Remaining findings are Low/Info with accepted monitoring limitations on cloaking/SERP automation. |
| **Blockers (must fix for GO)** | None |
| **Recommended fix timeline** | Low: next hardening cycle; Info: backlog / owner GSC verification ≤ 30 days |

### Go / no-go rubric applied

- [x] No open Critical findings
- [x] No open High findings
- [x] ASVS L2 controls sampled — public admin isolation improved; residual config hygiene gaps are Low/Info
- [x] Dynamic testing performed or limitation documented

## Threat model summary

| Item | Assessment |
|------|------------|
| **Purpose** | Public airport information: flights, services, shopping/dining, media, bilingual UX |
| **Data** | Public content; possible PII via contact/forms (not fully exercised); analytics; historical CMS credentials if admin relocated |
| **Actors** | Anonymous internet, automated bots/scrapers, credential stuffers, authenticated admins |
| **Trust boundaries** | Browser → Cloudflare → PHP/Yii (Plesk) → DB/files; third parties: Google Maps, Google Analytics (UA-123318937-2), jsDelivr/jQuery CDN, Google Translate |
| **ASVS** | **L2** — public national airport portal |
| **Severity scoping** | Public privileged surfaces prioritized; no credentialed admin testing; no password guessing |
| **Limitations** | Black-box live only; no source/repo access; CF challenges limit headless coverage; Search Console not available |

## Attack surface

| Surface | Location | Auth | Notes |
|---------|----------|------|-------|
| Public home | `/` | None | Legitimate airport portal; flight status |
| English | `/en` | None | Functional |
| Arabic | `/ar` | None | RTL localized |
| Admin alias | `/musdmin/` | — | **404** (Yii Not Found) — no Sign In UI (delta vs 2026-08-03) |
| Admin alias (no slash) | `/musdmin` | — | **404** — no redirect loop |
| Backend path | `/backend/web/site/login` | — | **404** — no login / no loop |
| Robots | `/robots.txt` | None | `Allow: /` + Disallows incl. `/musdmin/`; Sitemap declared |
| security.txt | `/.well-known/security.txt` | None | HTTP 404 (Yii layout — header/HTML analysis) |
| Favicon/static | `/favicon.ico` | None | Origin headers visible (PleskLin) |

## Phase 0 — Recon / stack detection

| Signal | Evidence |
|--------|----------|
| CDN/WAF | `server: cloudflare`; `cf-mitigated: challenge` on many headless GETs; `cdn-cgi/trace` → TLSv1.3, colo IAD |
| Origin platform | `x-powered-by: PleskLin` on `/robots.txt`, `/favicon.ico` |
| Framework | Cookies `advanced-frontend`, `_csrf-frontend`; meta `csrf-param` / `csrf-token`; Yii-style `Not Found (#404)` pages → **Yii2 Advanced** signals |
| Frontend libs | jQuery 3.7.1, Bootstrap 5.1.3, Google Maps JS API, gtag UA-123318937-2 |
| TLS cert | CN `muscatairport.co.om`, SAN `*.muscatairport.co.om`, issuer Google Trust Services WE1; notBefore 2026-07-16, notAfter 2026-10-15 |
| DNS | Cloudflare anycast `104.21.58.201`, `172.67.164.90` (+ AAAA) |
| Cipher | TLS 1.3 `TLS_AES_256_GCM_SHA384` |

## Scan summary (Phase 2)

| Scan | Tool | Result |
|------|------|--------|
| Crawler differential | `node scripts/crawler-differential.mjs` on `/`, `/en`, `/ar`, `/musdmin/` | All personas **challenged** → `BOTH_CHALLENGED` (inconclusive for cloaking) |
| Origin UA compare | Same tool + manual fetch `/.well-known/security.txt` | Titles identical (`Not Found (#404)`); `spam=false`; body hash differs due to per-request CSRF/nonce — **not cloaking** |
| Indexed-spam helper | `node scripts/spam-site-queries.mjs muscatairport.co.om` | Manual Google/Bing URLs emitted; DDG probes **0 titles**; query-echo `spamHits` = false positives |
| Baseline repo scan | `scripts/scan.mjs` | N/A to live target (skill repo only) |
| Browser dynamic | Computer-use agent | Homepage/en/ar clean; admin paths 404; no redirect loop |

## Findings

### Summary

| Severity | Count |
|----------|-------|
| Critical | 0 |
| High | 0 |
| Medium | 0 |
| Low | 3 |
| Info | 4 |

### Closed / not reproduced since 2026-08-03

| Prior ID | Title | 2026-08-10 status |
|----------|-------|-------------------|
| F-001 | Yii2 admin login publicly exposed at `/musdmin/` | **Remediated / not reproduced** — browser shows Yii `#404`, no Sign In form |
| F-002 | Admin path redirect loop discloses `/backend/web/site/.../login` | **Remediated / not reproduced** — `/musdmin` and `/backend/web/site/login` return 404 without loop |
| F-005 | `robots.txt` allow-all with no admin Disallow | **Improved** — now Disallows `/musdmin/` (+ other paths) and declares Sitemap |

---

### F-001: `X-Powered-By: PleskLin` technology disclosure

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **CVSS 3.1** | 3.7 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration |
| **ASVS** | V14.3.3 |
| **WSTG** | WSTG-INFO-08 |
| **Proactive Control** | C5 — Secure configuration |
| **Location** | Headers on cacheable origin responses (e.g. `/robots.txt`, `/favicon.ico`) |
| **Status** | Open |

**Description**

Origin responses advertise `X-Powered-By: PleskLin`, disclosing the hosting control panel family behind Cloudflare.

**Evidence**

```
HTTP/2 200
server: cloudflare
x-powered-by: PleskLin
strict-transport-security: max-age=31536000
cf-cache-status: HIT
```

(`curl -sI https://www.muscatairport.co.om/robots.txt`)

**Impact**

Aids fingerprinting for Plesk/PHP-targeted scanning (low direct exploitability).

**Reproduction**

1. `curl -sI https://www.muscatairport.co.om/robots.txt`
2. Observe `x-powered-by: PleskLin`.

**Remediation**

Disable `X-Powered-By` / equivalent Plesk header injection at the origin.

**Verification**

`curl -sI https://www.muscatairport.co.om/robots.txt` shows no `X-Powered-By`.

---

### F-002: Google Maps JavaScript API key embedded in public HTML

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

Origin Yii 404 layout (`/.well-known/security.txt`) includes Maps script with key prefix `AIzaSyD5Ucvp…` (full key redacted in committed artifacts).

**Impact**

Potential third-party quota/billing abuse if API/referrer restrictions are absent.

**Remediation**

Restrict the key to Maps JavaScript API and HTTP referrers for `muscatairport.co.om` / `www.muscatairport.co.om`; enable quota alerts.

**Verification**

Google Cloud Console shows referrer + API restrictions; unauthorized referrers denied.

---

### F-003: HSTS missing `includeSubDomains` and `preload` directives

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **CVSS 3.1** | 3.1 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **OWASP Top 10** | A05:2021 — Security Misconfiguration; A02:2021 — Cryptographic Failures |
| **ASVS** | V9.1.1 |
| **WSTG** | WSTG-CONF-07 |
| **Proactive Control** | C3 — Secure digital identity / transport |
| **Location** | `Strict-Transport-Security` on origin and CF responses |
| **Status** | Open (regression vs 2026-08-03 observation of `includeSubDomains; preload`) |

**Description**

HSTS is present with a one-year `max-age`, but sampled responses show only:

```
strict-transport-security: max-age=31536000
```

The prior MUSCAT audit observed `max-age=31536000; includeSubDomains; preload`. Without `includeSubDomains`, cookie/HSTS policy does not automatically cover all subdomains; without `preload`, browsers cannot rely on the HSTS preload list for first-visit HTTPS enforcement.

**Evidence**

```
# /robots.txt, /favicon.ico, /.well-known/security.txt (2026-08-10)
strict-transport-security: max-age=31536000
```

**Impact**

Reduced defense-in-depth against SSL-stripping / first-visit HTTP on subdomains or non-preloaded clients; TLS itself remains modern (TLS 1.3).

**Remediation**

Restore `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload` at Cloudflare and origin once all subdomains are HTTPS-ready; submit/maintain preload eligibility.

**Verification**

Response headers include `includeSubDomains; preload`; SSL Labs / header scanners confirm.

---

### F-004: Missing RFC 9116 `security.txt`

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 — informational |
| **OWASP Top 10** | A05:2021 |
| **WSTG** | WSTG-INFO-02 |
| **Proactive Control** | C9 |
| **Location** | `GET /.well-known/security.txt` → HTTP 404 |
| **Status** | Open |

**Evidence**

HTTP 404 Yii `Not Found (#404)` page (~65 KB) instead of a security contact policy.

**Remediation**

Publish `security.txt` with contact, expires, and preferred languages.

---

### F-005: Crawler differential inconclusive from datacenter IPs (Cloudflare challenge)

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **Status** | Accepted (limitation) |
| **WSTG** | WSTG-INFO-02 |
| **Location** | `scripts/crawler-differential.mjs` |

**Evidence**

For `/`, `/en`, `/ar`, `/musdmin/`: browser, Googlebot, Googlebot-smart, and Bingbot all received HTTP 403 with `cf-mitigated: challenge` and title `Just a moment...` → tool findings `BOTH_CHALLENGED`.

Supplemental origin path `/.well-known/security.txt`: all personas HTTP 404, title `Not Found (#404)`, `spam=false`. Automated `CONTENT_DIVERGENCE` on body hash is a **false positive** from per-request CSRF tokens/CSP nonces — not SEO cloaking.

Browser homepage/en/ar review found no cloaked spam content.

**Notes**

Residual cloaking risk cannot be fully cleared from this egress alone.

---

### F-006: Indexed-spam SERP verification incomplete (search-engine CAPTCHA)

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **Status** | Open (owner verification recommended) |
| **Location** | Google/Bing `site:` queries; `scripts/spam-site-queries.mjs` |

**Evidence**

- DDG HTML probes: **0 result titles**; `spamHits` for terms present in the query string only → **false positives**.
- Live site HTML/browser: **no** KLIK365 / POLA777 / slot / judi spam brands observed.

**Remediation**

Verify coverage and removals in Google Search Console; re-run `site:muscatairport.co.om` spam queries from an authenticated analyst session.

---

### F-007: Yii framework fingerprint via public error pages

| Field | Value |
|-------|-------|
| **Severity** | Info |
| **CVSS 3.1** | 0.0 — informational |
| **OWASP Top 10** | A05:2021 |
| **WSTG** | WSTG-ERROR-01, WSTG-INFO-08 |
| **Proactive Control** | C5 / C10 |
| **Location** | Public `#404` pages (e.g. `/musdmin/`, `/.well-known/security.txt`) |
| **Status** | Open |

**Description**

Unauthenticated visitors receive Yii-branded `Not Found (#404)` pages with full airport chrome, confirming framework family and error-handling style. This is lower risk than a live admin login but aids targeted reconnaissance.

**Evidence**

Browser screenshots `audit-artifacts/screenshots/10a6b.webp`, `7fca1.webp`, `7622c.webp` — heading **Not Found (#404)** with Yii default explanatory text.

**Remediation**

Serve generic edge 404/403 for sensitive path prefixes without framework chrome where practical; keep admin off the public hostname.

---

## OWASP Top 10 coverage matrix

| ID | Category | Findings | Notes |
|----|----------|----------|-------|
| A01 | Broken Access Control | — (prior public admin not reproduced) | `/musdmin*` / backend login → 404 in browser |
| A02 | Cryptographic Failures | F-003 | TLS 1.3 strong; HSTS directives incomplete |
| A03 | Injection | — | No destructive injection tests on prod |
| A04 | Insecure Design | — | Threat model L2 recorded |
| A05 | Security Misconfiguration | F-001, F-002, F-004, F-007 | Headers/stack/security.txt/error pages |
| A06 | Vulnerable Components | — | No public Yii core version banner; jQuery 3.7.1 observed |
| A07 | Auth Failures | — | Public admin Sign In not observed this run |
| A08 | Integrity Failures | — | No unexplained obfuscated PHP on sampled pages |
| A09 | Logging/Monitoring | F-004, F-006 | Disclosure channel / GSC follow-up |
| A10 | SSRF | — | No URL-fetch features tested |

## ASVS compliance summary (L2 — sampled)

| Area | Result |
|------|--------|
| V2 Auth | Improved — prior public admin UI not observed; MFA/admin hosting still unverified (no admin UI found) |
| V3 Session | Pass on sampled frontend cookies (Secure/HttpOnly/SameSite=Lax) |
| V5 Validation | Not fully tested (prod constraints) |
| V9 Communications | Partial — TLS 1.3 OK; HSTS missing includeSubDomains/preload |
| V14 Configuration | Partial — strong CSP; Plesk header & error fingerprint remain |

| Level | Controls checked (sample) | Passed | Failed / gap |
|-------|---------------------------|--------|--------------|
| L2 | Headers, cookies, TLS, admin exposure, cloaking/spam, robots | Cookie flags, TLS 1.3, CSP nonce/strict-dynamic, admin UI removed from prior path | Plesk header (F-001), HSTS directives (F-003) |

## Remediation roadmap

| Priority | Finding | Effort | Owner | Target |
|----------|---------|--------|-------|--------|
| 1 | F-003 Restore HSTS `includeSubDomains; preload` | S — CF/origin header | Airport IT / WAF | Next change window |
| 2 | F-001 Remove `X-Powered-By` | S | Hosting | Next change window |
| 2 | F-002 Restrict Maps API key | S | Cloud owners | Next change window |
| 3 | F-004 Publish security.txt | S | Web ops | Backlog |
| 3 | F-006 GSC spam verification | S | SEO/security | ≤ 30 days |
| 3 | F-007 Genericize sensitive-path errors | S–M | App vendor | Backlog |
| — | Confirm new admin entry is VPN/CF Access + MFA | M | Airport IT | Continuous |

## Appendix

### Tools used

- `scripts/crawler-differential.mjs`
- `scripts/spam-site-queries.mjs`
- `scripts/scan.mjs` (repo baseline only)
- `curl`, `openssl`
- Browser computer-use inspection (screenshots under `audit-artifacts/screenshots/`)

### Positive observations

- Prior public `/musdmin/` Sign In **not reproduced** (404)
- Prior `/musdmin` redirect-loop / `/backend/web` path disclosure **not reproduced**
- `robots.txt` now Disallows `/musdmin/` and other sensitive paths; Sitemap declared
- HSTS present (`max-age=31536000`)
- CSP with per-response nonces and `strict-dynamic` on origin HTML
- Frontend cookies: `Secure; HttpOnly; SameSite=Lax`
- HTTP → HTTPS 301
- TLS 1.3 with modern AEAD cipher
- No on-page SEO spam brands in browser review
- No obfuscated PHP beacon observed on sampled pages

### Limitations

- Headless/datacenter clients frequently receive Cloudflare managed challenges → incomplete automated HTML differential on primary URLs
- No authenticated admin testing; no credential guessing; no destructive payloads
- Google/Bing SERP spam confirmation not completed (automation CAPTCHA / empty DDG titles)
- Admin may have moved to an untested hostname or edge-gated path — not found on prior public aliases
- Black-box only — no application source or composer.lock review (A06 depth limited)

### Evidence index

| Artifact | Path |
|----------|------|
| Crawler differential JSON | `audit-artifacts/crawler-differential-1786384900183.json` |
| Spam query JSON | `audit-artifacts/spam-site-queries-muscatairport.co.om-1786384895924.json` |
| Browser notes | `audit-artifacts/browser-notes.md` |
| robots.txt capture | `audit-artifacts/robots.txt` |
| Origin 404 HTML (redacted key) | `audit-artifacts/security-txt-404-browser.html` |
| Admin 404 screenshots | `audit-artifacts/screenshots/10a6b.webp`, `7fca1.webp`, `7622c.webp` |
| Homepage / language screenshots | `audit-artifacts/screenshots/97db9.webp`, `aa189.webp`, `b76be.webp`, … |
| Machine-readable findings | `SECURITY-AUDIT-FINDINGS-MUSCAT-2026-08-10.json` |

---

*Report generated by fable-securityaudit for airport label **MUSCAT**. Standards: OWASP Top 10 2021, API Top 10 2023, ASVS 4.0, WSTG, CVSS 3.1, Proactive Controls v3. Audit-only — no production changes made.*
