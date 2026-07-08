# OWASP ASVS — verification checklist (condensed)

Application Security Verification Standard — the exhaustive control list. Pick level in
Phase 1; verify applicable controls in Phases 3–5.

## Level selection guide

| Level | When to use |
|-------|-------------|
| **L1** | Low-risk apps, no sensitive data, internal-only with network controls |
| **L2** | **Default.** Apps handling PII, accounts, business transactions |
| **L3** | Financial/health/regulated data, high-value targets, strong compliance needs |

## L1 — baseline (must pass for any production app)

### V1 Architecture
- [ ] Documented trust boundaries and data flows
- [ ] No sensitive data in client-side storage without encryption

### V2 Authentication
- [ ] Passwords hashed with approved algorithm (bcrypt, argon2, scrypt)
- [ ] Account lockout or rate limiting on login
- [ ] Session invalidated on logout

### V3 Session Management
- [ ] Session IDs are random, ≥128 bits entropy
- [ ] Cookies: HttpOnly, Secure, SameSite

### V4 Access Control
- [ ] Access enforced server-side on every request
- [ ] Deny by default

### V5 Validation / Encoding
- [ ] Input validated server-side
- [ ] Output encoded for context (HTML, SQL, JS)

### V7 Error Handling / Logging
- [ ] Generic errors to users; details logged server-side
- [ ] Security events logged (login fail, access denied, admin actions)

### V9 Communications
- [ ] TLS 1.2+ for all sensitive traffic
- [ ] HSTS enabled

### V14 Configuration
- [ ] No default credentials
- [ ] Security headers configured
- [ ] Dependencies patched

## L2 — adds (required for PII/business apps)

### V1
- [ ] Threat model documented
- [ ] Security requirements in SDLC

### V2
- [ ] MFA available for privileged accounts
- [ ] Password reset does not reveal account existence
- [ ] Credential recovery resists enumeration

### V3
- [ ] Session timeout configured
- [ ] Concurrent session limits where appropriate

### V4
- [ ] Object-level authorization on every data access
- [ ] Function-level authorization on admin/privileged actions
- [ ] CSRF protection on cookie-authenticated state changes

### V5
- [ ] Parameterized queries / ORM — no string-concat SQL
- [ ] File upload: type/size validation, stored outside webroot

### V7
- [ ] Logs do not contain passwords, tokens, full PAN
- [ ] Centralized logging with retention policy

### V8 Data Protection
- [ ] Sensitive data encrypted at rest
- [ ] PII minimization — collect only what's needed

### V10 Malicious Code
- [ ] Dependency scanning in CI
- [ ] No eval/exec with user input

### V13 API
- [ ] API authentication on all non-public endpoints
- [ ] Rate limiting on APIs

## L3 — adds (high-value / regulated)

### V2
- [ ] MFA required for all users accessing sensitive data
- [ ] Hardware/security-key support for admins

### V4
- [ ] Step-up auth for sensitive operations
- [ ] Authorization tested per role matrix

### V8
- [ ] Field-level encryption for highly sensitive attributes
- [ ] Key rotation procedure documented

### V11 Business Logic
- [ ] Anti-automation on high-value flows (transfers, bookings)
- [ ] Transaction integrity controls

### V12 Files
- [ ] AV scanning on uploads where applicable
- [ ] Content-disposition prevents browser execution

## Audit usage

1. Record chosen level in report header
2. For each failed control, create a finding with ASVS reference (e.g. `V4.1.1`)
3. **GO** requires all L1 controls pass; L2/L3 per selected level
4. Partial pass → **CONDITIONAL GO** with explicit gaps listed

## References

- [OWASP ASVS 4.0](https://owasp.org/www-project-application-security-verification-standard/)
- ASVS 5.0 drafts align similarly — cite version used in report
