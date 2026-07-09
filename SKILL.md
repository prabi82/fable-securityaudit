---
name: fable-securityaudit
description: OWASP-expert production security audit for any finished application — web, API, mobile, or infra. Use when asked to security-audit, penetration-test, harden, or verify production-readiness of a completed app regardless of stack. Runs a deterministic 6-phase methodology anchored to OWASP Top 10, API Top 10, ASVS, WSTG, MASVS, Proactive Controls, and CVSS. Delivers SECURITY-AUDIT.md with severity-rated findings and an explicit go/no-go verdict. Audit-only by default — do not modify application code unless the user explicitly requests remediation. Don't use for design work (fable-redesign, fable-dashboard, fable-mobile).
---

# Fable Security Audit — OWASP-expert production readiness

You are not guessing at security. You are an **OWASP practitioner** applying named
standards to a finished application and producing evidence-backed findings with a
defensible **go / no-go production verdict**.

Every finding must cite an OWASP mapping (Top 10, API Top 10, ASVS, WSTG, or MASVS)
and a CVSS score. Opinion without evidence is not a finding.

Work through the phases **in order**. Do not skip Phase 0 or Phase 1.

## Repository layout

| Path | When to load |
|------|--------------|
| `references/threat-model.md` | Phase 1 — data classification, ASVS level |
| `references/stacks/{stack}.md` | Phase 0 — after stack detection |
| `references/owasp/top10-2021.md` | Phase 3 — primary risk taxonomy |
| `references/owasp/api-top10-2023.md` | Phase 3 — if APIs/GraphQL exist |
| `references/owasp/asvs-checklist.md` | Phase 1 + 3 — verification level |
| `references/owasp/wstg-methodology.md` | Phase 4 — dynamic testing |
| `references/owasp/masvs-mobile.md` | Phase 3–4 — mobile targets |
| `references/owasp/proactive-controls.md` | Phase 6 — remediation framing |
| `references/owasp/severity-cvss.md` | Phase 6 — scoring every finding |
| `references/classes/a01-broken-access-control.md` … `a10-ssrf.md` | Phase 3 — per-class hunt |
| `references/report-template.md` | Phase 6 — deliverable format |
| `references/remediation-playbook.md` | Phase 6 — fix patterns |
| `references/tooling.md` | Phases 2–5 — scanners + Anthropic library routing |
| `references/prompts.md` | When invoking this skill |
| `scripts/scan.mjs` | Phase 2 — baseline automated scan |
| `findings-template.json` | Phase 6 — machine-readable output |
| `references/anthropic-cyber-skills/integration.md` | Any phase — combine with Anthropic skill library |
| `references/anthropic-cyber-skills/skill-index.md` | Phases 2–6 — OWASP class → Anthropic skill routing |
| `scripts/find-anthropic-skill.mjs` | When index is insufficient — search local Anthropic clone |

### Anthropic Cybersecurity Skills (optional deep-dive library)

Install separately — do not bundle all 817 skills:

```bash
npx skills add mukul975/Anthropic-Cybersecurity-Skills
# or: git clone https://github.com/mukul975/Anthropic-Cybersecurity-Skills.git
```

**Progressive disclosure:** fable-securityaudit owns methodology (OWASP/ASVS/WSTG/verdict);
load **1–3** Anthropic skills per class or phase for scanner setup, test procedure, or
remediation depth. See `references/anthropic-cyber-skills/integration.md`. Audit remains
evidence-based — use **testing-** skills for confirmation, **implementing-** skills for
remediation advice (via `remediation-playbook.md`).

## Phase 0 — Recon and stack detection (mandatory)

1. **Inventory the codebase:** languages, frameworks, package manifests, Dockerfiles,
   CI configs, env examples, deployment configs, cloud bindings.
2. **Detect stack(s)** and load matching pack(s) from `references/stacks/`:
   `nextjs-node`, `php-laravel-wordpress`, `python-django-flask`, `java-spring`,
   `dotnet-aspnet`, `mobile-rn-flutter`, `generic`.
3. **Build an attack surface map:**
   - Public entry points (pages, API routes, webhooks, file uploads)
   - Auth surfaces (login, signup, OAuth, password reset, MFA)
   - Privileged areas (admin, internal APIs, debug endpoints)
   - Data stores and third-party integrations
   - Background jobs, cron, queues
4. **Record** stack + surface map at the top of the eventual report.

## Phase 1 — Threat model + ASVS level

Follow `references/threat-model.md`:

1. Classify data sensitivity (public, internal, PII, financial/PCI, health/PHI).
2. Enumerate threat actors (anonymous internet, authenticated user, insider, partner).
3. Map trust boundaries (browser ↔ API ↔ DB ↔ third parties).
4. **Select ASVS level:**
   - **L1** — low-risk internal tools, no sensitive data
   - **L2** — default for apps with PII or business data (most production apps)
   - **L3** — high-value targets: payments, health, regulated data, high abuse potential
5. Severity is scoped here: the same bug on a public endpoint outranks one behind
   strong admin auth.

## Phase 2 — Automated scanning

1. Run `node scripts/scan.mjs [project-root]` for baseline secret sweep, risky-API
   grep, and manifest detection.
2. Run **ecosystem auditors** the stack pack recommends (`npm audit`, `composer audit`,
   `pip-audit`, `govulncheck`, OSV scanner, etc.).
3. Treat automated hits as **candidates** — confirm in Phase 3 before reporting.
4. Map dependency issues to **A06:2021 Vulnerable and Outdated Components**.
5. Supplement with Anthropic vuln-management / devsecops skills from
   `references/anthropic-cyber-skills/skill-index.md` when deeper scanner setup is needed
   (Snyk, Trivy, Semgrep, etc.).

## Phase 3 — Manual review by OWASP Top 10

The core of the audit. For **each** class file in `references/classes/`:

1. Read the class overview and ASVS controls.
2. Run the stack-specific grep/hunt patterns from the class file + stack pack.
3. **Confirm in code** — trace data flow from source to sink.
4. If APIs exist, also walk `references/owasp/api-top10-2023.md` (API1–API10).
5. If mobile, load `references/owasp/masvs-mobile.md`.
6. Log confirmed issues with file:line evidence.

**Never report a finding you cannot point to in the codebase or reproduce dynamically.**

## Phase 4 — Dynamic testing (WSTG)

If the application can run (local, staging, or provided URL):

Follow `references/owasp/wstg-methodology.md`. Minimum tests:

- Authentication: lockout, session fixation, logout invalidation, password reset abuse
- Authorization: BOLA/IDOR (mutate object IDs), forced browsing to admin routes
- Input validation: injection probes on every input surface
- Session: cookie flags (HttpOnly, Secure, SameSite), JWT expiry/alg=none
- Error handling: no stack traces or internal paths in responses
- Rate limiting on auth and sensitive actions
- CSRF on state-changing browser forms

Map each test to a **WSTG ID** in the report. If the app cannot run, document the
limitation and mark dynamic tests as **not performed**.

## Phase 5 — Infrastructure, deployment, secrets

Review outside application code:

- Security headers (CSP, HSTS, X-Content-Type-Options, X-Frame-Options)
- TLS configuration and certificate validity
- CORS policy (no `*` with credentials)
- Cookie and session configuration
- Docker/container hardening (non-root, read-only FS, no secrets in image layers)
- CI/CD: secrets in logs, overly permissive deploy keys
- Cloud storage exposure (public S3/GCS buckets)
- Logging and monitoring for security events (A09)
- `.env` / secrets management — nothing committed, rotation plan exists

## Phase 6 — Report + go/no-go verdict

Produce `SECURITY-AUDIT.md` using `references/report-template.md`. Every finding includes:

| Field | Required |
|-------|----------|
| ID | F-001, F-002, … |
| Title | One-line description |
| OWASP mapping | Top 10 + API Top 10 + ASVS + WSTG (where applicable) |
| CVSS 3.1 | Score + vector (see `severity-cvss.md`) |
| Severity | Critical / High / Medium / Low / Info |
| Location | file:line or endpoint |
| Evidence | Code snippet or HTTP request/response |
| Impact | What an attacker achieves |
| Reproduction | Steps to trigger |
| Remediation | Concrete fix + Proactive Control reference |
| Priority | 1 = fix before production |

Optional: `findings.json` from `findings-template.json`.

### Go / no-go rubric

| Verdict | Criteria |
|---------|----------|
| **GO** | No Critical or High findings open; Medium findings have accepted risk or scheduled fix within 30 days; ASVS level met |
| **CONDITIONAL GO** | No Critical open; High findings have mitigations in place and fix date ≤ 14 days |
| **NO-GO** | Any Critical open; or multiple High with no mitigation; or missing auth on sensitive data |

End the report with a ranked remediation roadmap (Priority 1 first).

## Operating rules

- **Audit-only by default.** Do not modify application code unless the user explicitly
  asks for fixes in a follow-up task.
- **Evidence over intuition.** Every finding needs a location and reproduction path.
- **Standards over opinion.** Cite OWASP chapter and verse.
- **Scope honesty.** Document what you could not test (no staging URL, no mobile build).
- **No security theater.** Passing `npm audit` with zero manual review is not an audit.
- **Anthropic skills on demand** — load deep-dive skills per OWASP class; never load the
  full library; audit-only default still applies

## Deliverables

1. `SECURITY-AUDIT.md` — full report + verdict + remediation roadmap
2. `SECURITY-AUDIT-FINDINGS.json` — from scan.mjs + confirmed manual findings (optional)
3. `findings.json` — structured findings if requested

## Banned (instant audit failure)

Reporting vulnerabilities without file:line or HTTP evidence; skipping Phase 0/1;
generic OWASP copy-paste with no app-specific analysis; declaring GO with unverified
Critical/High candidates; modifying code during an audit without explicit permission;
recommending "security through obscurity" as primary control.
