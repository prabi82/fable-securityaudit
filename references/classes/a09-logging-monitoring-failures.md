# A09:2021 — Security Logging and Monitoring Failures

**OWASP:** A09 | **ASVS:** V7.x | **Proactive Control:** C9

## What it is

Insufficient logging, monitoring, and alerting — breaches go undetected; no audit trail
for auth failures, access control violations, or admin actions.

## Hunt patterns

```
# Missing auth failure logging
(login|signin|auth).*(catch|fail)(?!.*log)
catch.*\{[^}]*(?!console\.|logger\.|log\.)

# Secrets in logs
(log|logger|console)\.(log|info|error|debug).*(password|token|secret|authorization)

# No structured logging
console\.log\(.*error
# — no correlation ID, no user context
```

## Logging checklist

- [ ] Failed login attempts logged (user, IP, timestamp) — not password
- [ ] Access control failures logged (403 attempts on admin routes)
- [ ] Admin/privileged actions logged with actor identity
- [ ] Logs do not contain passwords, full tokens, credit card numbers
- [ ] Logs centralized (not only stdout in ephemeral containers)
- [ ] Retention policy defined (≥90 days for security logs)
- [ ] Alerting on anomaly patterns (spike in 401/403, mass password resets)

## What to verify absent

- Passwords or session tokens in log statements
- PII logged without business need
- Debug logging enabled in production

## Remediation

- Structured logging with correlation IDs (C9)
- Security event taxonomy: AUTH_FAIL, ACCESS_DENIED, ADMIN_ACTION, INPUT_VALIDATION_FAIL
- SIEM or alerting integration for Critical/High patterns
- Regular log review procedure documented

## ASVS references

- V7.1.1 — Security logging
- V7.2.1 — No sensitive data in logs
- V7.3.1 — Security event alerting
