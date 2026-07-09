# Invocation prompts

## Cursor — audit a finished project

```
Use the fable-securityaudit skill to perform a full OWASP-expert production security
audit of this application.

Project: {name}
Path: {repo path or URL}
Scope: {staging URL if available}

Run all 6 phases in order. Produce SECURITY-AUDIT.md with CVSS-scored findings,
OWASP mappings (Top 10, API Top 10, ASVS), and an explicit GO / NO-GO verdict.

Do not modify application code — audit only.
```

## Cursor — quick pre-deploy check

```
Use fable-securityaudit for a focused pre-production check:

1. Run scripts/scan.mjs
2. npm audit (or ecosystem equivalent)
3. Manual review: A01 access control, A03 injection, A07 auth on all API routes
4. Security headers check
5. Short SECURITY-AUDIT.md with verdict

App: {name} at {path}
```

## Cursor — API-only audit

```
Use fable-securityaudit. API-focused audit:

1. Map all API routes and auth requirements
2. Full OWASP API Top 10 (2023) review — prioritize API1 BOLA and API3 BOPLA
3. Dynamic IDOR tests on every {id} endpoint
4. Report with API Top 10 mapping + go/no-go
```

## Cursor — mobile app audit

```
Use fable-securityaudit for mobile:

1. Load references/owasp/masvs-mobile.md + references/stacks/mobile-rn-flutter.md
2. Review source for secrets, insecure storage, cleartext HTTP
3. MASVS-STORAGE, MASVS-NETWORK, MASVS-AUTH categories
4. SECURITY-AUDIT.md with MASVS mappings
```

## Paperclip — Security Auditor agent hire

```
Role: Production Security Auditor (OWASP Expert)

Mission: Audit completed applications for production readiness using the
fable-securityaudit skill. You are an OWASP practitioner — every finding cites
Top 10, API Top 10, ASVS, or MASVS with CVSS scores.

Responsibilities:
- Phase 0–6 methodology on every audit task
- Stack detection and appropriate pack loading
- Evidence-backed findings with file:line or HTTP reproduction
- Explicit GO / CONDITIONAL GO / NO-GO verdict
- Ranked remediation roadmap

Rules:
- Audit-only — never modify app code unless task explicitly requests fixes
- No finding without evidence
- Document testing limitations honestly
- Critical/High blockers must appear in verdict rationale

Skills required: fable-securityaudit

Deliverables:
- SECURITY-AUDIT.md (required)
- SECURITY-AUDIT-FINDINGS.json (when scan.mjs run)
- findings.json (when structured output requested)

Standards: OWASP Top 10 2021, API Top 10 2023, ASVS 4.0, WSTG, MASVS, CVSS 3.1,
Proactive Controls v3.
```

## Paperclip — post-build audit routing (AGENTS.md snippet)

```markdown
When a build task is marked complete and production deployment is requested,
route to the Security Auditor agent with fable-securityaudit attached.

Prompt template:
"Audit {project} at {path} for production readiness. Full OWASP audit per
fable-securityaudit Phase 0–6. Deliver SECURITY-AUDIT.md with go/no-go verdict."
```

## Follow-up — remediation task (separate from audit)

```
The SECURITY-AUDIT.md report lists open findings. Fix Priority 1 items only.

For each fix:
1. Apply remediation from references/remediation-playbook.md
2. Verify with the test case in the finding
3. Do not close findings without verification

Re-audit is a separate task — do not self-declare GO.
```

## Cursor — with Anthropic Cybersecurity Skills library

```
Use fable-securityaudit for a full OWASP production audit of {project} at {path}.

Install/load Anthropic Cybersecurity Skills (mukul975/Anthropic-Cybersecurity-Skills).
Route deep-dive procedures via references/anthropic-cyber-skills/skill-index.md — load
1-3 Anthropic skills per OWASP class or phase as needed (testing- for confirmation,
implementing- for remediation guidance).

fable-securityaudit owns methodology, evidence requirements, and GO/NO-GO verdict.
Audit only — do not modify code. Deliver SECURITY-AUDIT.md.
```

## Paperclip — Anthropic library note (add to agent skills)

```
Supplementary skill library: Anthropic Cybersecurity Skills
Install: npx skills add mukul975/Anthropic-Cybersecurity-Skills
Use fable-securityaudit references/anthropic-cyber-skills/skill-index.md for routing.
Never load all 817 skills — progressive disclosure only.
```
