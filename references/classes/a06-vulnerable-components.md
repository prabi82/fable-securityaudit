# A06:2021 — Vulnerable and Outdated Components

**OWASP:** A06 | **ASVS:** V10.x, V14.2.x | **Proactive Control:** C6

## What it is

Using libraries, frameworks, or OS packages with known vulnerabilities, unsupported
versions, or no patch process.

## Automated scans (Phase 2)

| Ecosystem | Command |
|-----------|---------|
| npm | `npm audit` / `npm audit --production` |
| Composer | `composer audit` |
| pip | `pip-audit -r requirements.txt` |
| Go | `govulncheck ./...` |
| Maven | OWASP Dependency-Check |
| .NET | `dotnet list package --vulnerable` |
| Multi | `osv-scanner -r .` |

Also run `node scripts/scan.mjs` for manifest detection.

## Manual checks

- [ ] Lockfiles committed (`package-lock.json`, `composer.lock`, etc.)
- [ ] No pinned versions on known-vulnerable packages (check NVD/OSV)
- [ ] Framework version supported (not EOL — e.g. old PHP, Node, Django)
- [ ] CDN scripts pinned with SRI hashes
- [ ] Docker base images not outdated (`FROM node:14` etc.)

## Grep patterns

```
# Unpinned CDN scripts without integrity
<script\s+src=["']https://(?!.*integrity)
cdn\.jsdelivr|unpkg\.com|cdnjs

# Old framework indicators
"next":\s*"(1[0-3]|\d)\.
"react":\s*"1[0-6]\.
"wordpress":\s*"[0-4]\.
```

## Remediation

- Automated dependency scanning in CI (C6)
- SLA: Critical CVE patched within 48h; High within 7 days
- Pin dependencies; use Dependabot/Renovate
- Remove unused dependencies
- Document exception process for unfixable transitive deps

## ASVS references

- V10.2.1 — Dependency check before deployment
- V14.2.1 — Unnecessary features removed
