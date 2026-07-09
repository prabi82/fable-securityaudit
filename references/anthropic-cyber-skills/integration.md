# Anthropic Cybersecurity Skills — integration guide

[fable-securityaudit](https://github.com/prabi82/fable-securityaudit) is the **methodology router**
(OWASP Top 10, ASVS, WSTG, GO/NO-GO). [Anthropic Cybersecurity
Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) is the **deep-dive skill
library** (817 workflows with MITRE ATT&CK, NIST CSF, OWASP Top 10 2025 mappings).

Use both together:

| Layer | Repo | Role |
|-------|------|------|
| Audit orchestration | **fable-securityaudit** | Phases, ASVS level, class checklists, verdict |
| Technique / tooling depth | **Anthropic Cybersecurity Skills** | Scanner setup, SAST rules, hardening steps, test procedures |

## Install the library

```bash
npx skills add mukul975/Anthropic-Cybersecurity-Skills

# Or clone
git clone https://github.com/mukul975/Anthropic-Cybersecurity-Skills.git
```

## How agents combine them

1. **Start with fable-securityaudit** — Phase 0 stack detect, Phase 1 threat model + ASVS level.
2. **Phase 2 automated scan** — run `scripts/scan.mjs` + ecosystem auditors; supplement with
   Anthropic vuln-management / devsecops skills from `skill-index.md`.
3. **Phase 3 manual review** — fable `references/classes/a01–a10` for hunt patterns; load
   matching Anthropic **testing-** / **performing-** skills when confirming a class needs
   deeper procedure (e.g. JWT audit, BOLA testing).
4. **Phase 4 dynamic testing** — fable WSTG methodology + Anthropic web/api testing skills
   for Burp/proxy execution detail (audit remains evidence-based, not full red team).
5. **Phase 6 report** — fable `SECURITY-AUDIT.md` format; use Anthropic CVSS/triage skills
   for prioritization consistency.
6. **Audit-only default** — do not modify app code unless remediation is a separate task.
   Anthropic **implementing-** skills inform remediation advice; apply via
   `references/remediation-playbook.md`.

## Discover skills dynamically

```bash
node scripts/find-anthropic-skill.mjs /path/to/Anthropic-Cybersecurity-Skills --query "dependency scanning"
node scripts/find-anthropic-skill.mjs /path/to/Anthropic-Cybersecurity-Skills --subdomain devsecops
node scripts/find-anthropic-skill.mjs /path/to/Anthropic-Cybersecurity-Skills --tag owasp
```

## Relationship to fable-pentest

| Need | Skill |
|------|-------|
| Production readiness / GO-NO-GO | **fable-securityaudit** |
| Active exploitation engagement | **fable-pentest** |

After pentest findings, run fable-securityaudit to verify fixes and broader ASVS coverage.
Anthropic skills can support both — load **testing-** skills for pentest, **implementing-**
skills for audit remediation guidance.

## Curated index

See [skill-index.md](./skill-index.md) for phase/OWASP class → Anthropic skill mapping.

## Framework crosswalk

| fable-securityaudit | Anthropic mappings |
|---------------------|-------------------|
| OWASP Top 10 2021 | `mappings/owasp/` (Top 10 2025 — compatible categories) |
| ASVS | devsecops + web-application-security skills |
| WSTG Phase 4 | web-application-security + api-security skills |
| CVSS | `prioritizing-vulnerabilities-with-cvss-scoring` |
| MITRE (optional in report) | Every Anthropic skill frontmatter |
