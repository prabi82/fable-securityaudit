# fable-securityaudit

Agent skill bundle for **OWASP-expert production security audits** of any finished
application — web, API, mobile, or infrastructure — regardless of stack.

Fourth member of the fable family:

| Skill | Surface |
|-------|---------|
| [fable-redesign](https://github.com/prabi82/fable-redesign) | Marketing websites |
| [fable-dashboard](https://github.com/prabi82/fable-dashboard) | Admin logins + dashboards |
| [fable-mobile](https://github.com/prabi82/fable-mobile) | Mobile app UX/UI |
| **fable-securityaudit** | Production security audits |

## What it does

- **OWASP-anchored:** every finding maps to Top 10, API Top 10, ASVS, WSTG, or MASVS
- **Stack-agnostic:** detects Next.js, PHP/Laravel/WordPress, Python, Java/Spring, .NET,
  React Native/Flutter — or falls back to generic patterns
- **Deterministic methodology:** 6 phases run in order — recon, threat model, automated
  scan, manual Top 10 review, dynamic WSTG tests, infra review, report + verdict
- **Evidence-required:** no finding without file:line or HTTP reproduction
- **Production verdict:** explicit **GO / CONDITIONAL GO / NO-GO** with CVSS-scored findings
- **Audit-only by default:** does not modify application code unless remediation is requested
- **Anthropic skill library integration:** routes to [Anthropic Cybersecurity
  Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) for scanner setup,
  test procedures, and remediation depth without duplicating the library

## Anthropic Cybersecurity Skills

fable-securityaudit is the **audit router**; Anthropic's repo is the **technique library**.

```bash
npx skills add mukul975/Anthropic-Cybersecurity-Skills
node scripts/find-anthropic-skill.mjs /path/to/Anthropic-Cybersecurity-Skills --subdomain devsecops
```

| File | Purpose |
|------|---------|
| `references/anthropic-cyber-skills/integration.md` | How to combine both skill sets |
| `references/anthropic-cyber-skills/skill-index.md` | Phase/OWASP class → Anthropic skill map |
| `scripts/find-anthropic-skill.mjs` | Search local Anthropic clone by tag/subdomain/query |

## OWASP coverage matrix

| Standard | Used in | Purpose |
|----------|---------|---------|
| OWASP Top 10 (2021) | Phase 3 | Primary risk taxonomy — A01–A10 class files |
| OWASP API Top 10 (2023) | Phase 3 | API1–API10 for REST/GraphQL/route handlers |
| OWASP ASVS 4.0 | Phase 1, 3, 6 | Verification level L1/L2/L3 checklist |
| OWASP WSTG | Phase 4 | Dynamic test procedures by test ID |
| OWASP MASVS | Phase 3–4 | Mobile app verification |
| OWASP Proactive Controls v3 | Phase 6 | Remediation framing |
| CVSS 3.1 | Phase 6 | Severity scoring |

## Repository structure

```
fable-securityaudit/
├── SKILL.md                          # Lean phase router — start here
├── findings-template.json            # Machine-readable findings schema
├── scripts/
│   ├── scan.mjs                      # Baseline secret/dependency/risky-API scanner
│   └── find-anthropic-skill.mjs      # Search Anthropic skill library clone
└── references/
    ├── anthropic-cyber-skills/
    │   ├── integration.md            # fable + Anthropic library guide
    │   └── skill-index.md            # Phase/OWASP → Anthropic skill routing
    ├── owasp/
    │   ├── top10-2021.md             # A01–A10 audit intent
    │   ├── api-top10-2023.md         # API1–API10 hunting focus
    │   ├── asvs-checklist.md         # L1/L2/L3 verification controls
    │   ├── wstg-methodology.md       # Dynamic test procedures
    │   ├── masvs-mobile.md           # Mobile verification standard
    │   ├── proactive-controls.md     # C1–C10 remediation framing
    │   └── severity-cvss.md          # CVSS scoring guide
    ├── classes/                      # One file per Top 10 category
    │   ├── a01-broken-access-control.md
    │   ├── a02-cryptographic-failures.md
    │   ├── … (A03–A09)
    │   └── a10-ssrf.md
    ├── stacks/                       # Stack-specific footguns + scanners
    │   ├── nextjs-node.md
    │   ├── php-laravel-wordpress.md
    │   ├── python-django-flask.md
    │   ├── java-spring.md
    │   ├── dotnet-aspnet.md
    │   ├── mobile-rn-flutter.md
    │   └── generic.md
    ├── threat-model.md               # Phase 1 worksheet + ASVS level chooser
    ├── report-template.md            # SECURITY-AUDIT.md deliverable format
    ├── remediation-playbook.md       # Fix patterns by Proactive Control
    ├── tooling.md                    # Scanners + Anthropic library routing
    └── prompts.md                    # Cursor / Paperclip invocation templates
```

## Install

### Cursor

Clone or copy into your skills directory:

```bash
git clone https://github.com/prabi82/fable-securityaudit.git
# Copy SKILL.md + references/ + scripts/ to ~/.cursor/skills/ or project .cursor/skills/
```

Or reference directly when the repo is on disk — Cursor loads `SKILL.md` from agent skills.

### Paperclip AI

1. Add this repo to your company skill library
2. Attach `fable-securityaudit` to a **Security Auditor** agent
3. Route post-build tasks via agent instructions — see `references/prompts.md` for the hire package

## Quick start

```
Use the fable-securityaudit skill to audit {project name} at {path}.

Run Phase 0–6. Produce SECURITY-AUDIT.md with OWASP mappings, CVSS scores,
and a GO / NO-GO production verdict. Audit only — do not modify code.
```

### Baseline scan (Phase 2)

```bash
node scripts/scan.mjs /path/to/project
```

Outputs JSON to stdout and writes `SECURITY-AUDIT-FINDINGS.json` in the project root.

## Deliverables

| File | When |
|------|------|
| `SECURITY-AUDIT.md` | Every audit — full report + verdict |
| `SECURITY-AUDIT-FINDINGS.json` | After running scan.mjs |
| `findings.json` | When structured tracking requested |

## Go / no-go rubric

| Verdict | Criteria |
|---------|----------|
| **GO** | No Critical/High open; ASVS level met |
| **CONDITIONAL GO** | No Critical; High mitigated + fix ≤ 14 days |
| **NO-GO** | Any Critical open; or unmitigated High on sensitive data |

## Deliberately not included

- No variation engine (audits are exhaustive, not randomized)
- No design/brand tooling
- No auto-remediation by default (audit/fix separation)

## License

Use freely within your agent workflows. OWASP standards referenced are © OWASP Foundation.
