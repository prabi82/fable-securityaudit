# Tooling map (Phases 2–5)

Tool-agnostic skill: use what's available. Manual techniques always work.

## Phase 2 — Automated scanning

| Purpose | fable tool | Ecosystem / Anthropic supplement |
|---------|------------|----------------------------------|
| Baseline sweep | `scripts/scan.mjs` | — |
| Dependencies | Stack pack recommends | `performing-sca-dependency-scanning-with-snyk` |
| Containers / IaC | Dockerfile, compose review | `scanning-iac-and-images-with-trivy` |
| SAST | grep + manual | `implementing-semgrep-for-custom-sast-rules` |
| DAST supplement | staging URL only | `performing-web-application-scanning-with-nikto` |

Run fable `scan.mjs` first; treat automated hits as candidates for Phase 3.

## Phase 3 — Manual review

| Purpose | fable tool | Anthropic supplement |
|---------|------------|---------------------|
| OWASP Top 10 hunt | `references/classes/a01–a10` | `skill-index.md` per class |
| API Top 10 | `references/owasp/api-top10-2023.md` | `testing-api-security-with-owasp-top-10` |
| Mobile | `references/owasp/masvs-mobile.md` | `conducting-mobile-app-penetration-test` |

## Phase 4 — Dynamic testing (WSTG)

| Purpose | fable tool | Anthropic supplement |
|---------|------------|---------------------|
| Test procedures | `references/owasp/wstg-methodology.md` | web/api testing skills in skill-index |
| Auth / JWT | WSTG IDs | `testing-jwt-token-security` |
| IDOR / BOLA | Manual matrix | `testing-for-broken-access-control` |

Audit dynamic tests are **confirmatory** — minimal impact; full exploitation belongs in
fable-pentest.

## Phase 5 — Infrastructure

| Purpose | Manual check | Anthropic supplement |
|---------|--------------|---------------------|
| Headers / TLS | curl, browser | `performing-security-headers-audit` |
| Cloud / K8s | config review | `--subdomain cloud-security` via find script |

## Anthropic Cybersecurity Skills (technique library)

```bash
npx skills add mukul975/Anthropic-Cybersecurity-Skills
node scripts/find-anthropic-skill.mjs /path/to/Anthropic-Cybersecurity-Skills --query "dependency scanning"
node scripts/find-anthropic-skill.mjs /path/to/Anthropic-Cybersecurity-Skills --subdomain devsecops
```

See `references/anthropic-cyber-skills/integration.md` and `skill-index.md`.

Load 1–3 skills per phase/class on demand; do not load all 817 skills.

## When no tools installed

Minimum viable audit:

1. `node scripts/scan.mjs <project-root>`
2. Ecosystem auditor (`npm audit`, `composer audit`, etc.)
3. Manual walk of `references/classes/` with grep patterns
4. curl/browser for headers and auth checks

Document "manual tooling only" in report methodology section.
