# Stack pack: Generic (stack-agnostic)

Use when no specific framework pack matches, or for polyglot/monorepo apps.

## Detection approach

1. Run `node scripts/scan.mjs .` — read `detectedStacks` output
2. Glob for entry points: `main.*`, `index.*`, `server.*`, `app.*`
3. Identify languages by extension: `.js`, `.py`, `.php`, `.go`, `.rb`, `.java`, `.cs`
4. Load **all** applicable stack packs if monorepo

## Universal hunt patterns

```
# Secrets
(password|secret|api[_-]?key|token|private[_-]?key)\s*[:=]\s*['"][^'"]{8,}['"]
AKIA[0-9A-Z]{16}|sk_(live|test)_

# Injection sinks
(eval|exec|system|popen|shell_exec|passthru)\s*\(
(query|execute)\(['"`].*\$\{|\+

# Auth gaps
(admin|internal|debug|swagger|graphql).*route
# — verify auth middleware present

# Misconfiguration
DEBUG\s*=\s*(True|true|1)
http://(?!localhost)
```

## Universal scanners

```bash
node scripts/scan.mjs .
# If present:
npm audit && composer audit && pip-audit -r requirements.txt
osv-scanner -r .
```

## File types to always review

| File | Why |
|------|-----|
| `.env`, `.env.example` | Secret leakage patterns |
| `Dockerfile`, `docker-compose.yml` | Root user, exposed ports, baked secrets |
| CI configs (`.github/workflows/`, `.gitlab-ci.yml`) | Secret exposure, permissive deploy |
| `nginx.conf`, reverse proxy configs | Headers, TLS, path routing |
| Auth middleware / guards | Central authorization |
| Database migration files | Sensitive column handling |
| README / docs | Accidental credential examples |

## Infrastructure (Phase 5) — always apply

- Security headers on all HTTP responses
- TLS 1.2+ with valid certificates
- No default credentials on any service
- Principle of least privilege on cloud IAM
- Logging of auth failures and admin actions

## When to escalate

If the app handles PCI, HIPAA, or regulated data and no stack pack covers the
framework — note in report and apply **ASVS L3** checklist in full.

## Combine with

- All `references/classes/a01` … `a10` files
- `references/owasp/api-top10-2023.md` if any HTTP API surface exists
- `references/owasp/masvs-mobile.md` if mobile artifacts present
