# A05:2021 — Security Misconfiguration

**OWASP:** A05 | **ASVS:** V14.x | **Proactive Control:** C5

## What it is

Insecure defaults, incomplete configs, open cloud storage, verbose errors, unnecessary
features enabled, missing security headers.

## Hunt patterns

```
# Debug mode in production
DEBUG\s*=\s*True|NODE_ENV.*development
app\.debug\s*=\s*True
WP_DEBUG\s*=\s*true

# Default credentials
admin.*admin|root.*root|password.*password
DEFAULT_.*PASSWORD

# Verbose errors
app\.use\(.*error.*stack
display_errors\s*=\s*On
detailed.*error.*true

# Permissive CORS
Access-Control-Allow-Origin.*\*
cors\s*\(\s*\)|cors\s*\(\s*\{[^}]*origin:\s*['"]?\*['"]?

# Open directory listing
autoindex\s+on|Options\s+\+Indexes
```

## Header checklist (Phase 5)

| Header | Expected |
|--------|----------|
| Strict-Transport-Security | max-age ≥ 31536000; includeSubDomains |
| Content-Security-Policy | Restrictive policy present |
| X-Content-Type-Options | nosniff |
| X-Frame-Options | DENY or SAMEORIGIN |
| Referrer-Policy | strict-origin-when-cross-origin or stricter |
| Permissions-Policy | Restrict camera/mic/geolocation as appropriate |

## Infrastructure checks

- [ ] No `.env` committed; `.env.example` has placeholders only
- [ ] Docker runs as non-root
- [ ] Admin panels not on public internet without IP allowlist/VPN
- [ ] Cloud buckets not public unless intentional static assets
- [ ] Unused endpoints/services disabled (GraphQL introspection in prod?)

## Remediation

- Production config hardening checklist in CI (C5)
- Generic error pages; log details server-side only
- Security headers via middleware/reverse proxy
- Regular config audits; infrastructure as code

## ASVS references

- V14.1.1 — Build and deploy processes
- V14.4.1 — HTTP security headers
- V14.5.1 — Default credentials changed
