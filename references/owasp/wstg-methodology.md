# OWASP WSTG — dynamic testing methodology

Use in Phase 4 when the application runs (local, staging, or provided URL). Map each
executed test to a WSTG ID in the report.

## Pre-flight

- [ ] Obtain explicit authorization to test (scope document or user confirmation)
- [ ] Use staging/test environment when possible — never destructive tests on production
- [ ] Record base URL, test accounts (user + admin if available), and limitations

## Authentication testing (WSTG-AUTHN)

| ID | Test | Pass criteria |
|----|------|---------------|
| WSTG-AUTHN-01 | Password policy | Min length, complexity enforced server-side |
| WSTG-AUTHN-02 | Default credentials | No admin/admin, root/root |
| WSTG-AUTHN-03 | Weak lockout | Account locks or rate-limits after N failures |
| WSTG-AUTHN-04 | Bypass auth | Protected routes return 401/403 without session |
| WSTG-AUTHN-06 | Browser cache | Sensitive pages have Cache-Control: no-store |
| WSTG-AUTHN-07 | Weak password recovery | Reset tokens single-use, expire, no user enumeration |
| WSTG-AUTHN-09 | Session fixation | New session ID issued post-login |
| WSTG-AUTHN-10 | JWT | alg=none rejected; exp enforced; secret not in client |

## Authorization testing (WSTG-AUTHZ)

| ID | Test | Pass criteria |
|----|------|---------------|
| WSTG-AUTHZ-01 | Directory traversal | Cannot read `/etc/passwd` via `../` |
| WSTG-AUTHZ-02 | Bypass authz | User cannot access admin functions |
| WSTG-AUTHZ-03 | Privilege escalation | User cannot grant self admin role |
| WSTG-AUTHZ-04 | IDOR | User A cannot read/modify User B's objects |
| WSTG-AUTHZ-05 | OAuth misuse | redirect_uri strictly validated |

## Session management (WSTG-SESS)

| ID | Test | Pass criteria |
|----|------|---------------|
| WSTG-SESS-01 | Session schema | Cookie flags correct |
| WSTG-SESS-02 | Cookie attributes | HttpOnly, Secure, SameSite=Lax/Strict |
| WSTG-SESS-03 | Session fixation | ID rotates on login |
| WSTG-SESS-06 | Logout | Session invalidated server-side |
| WSTG-SESS-07 | Timeout | Idle timeout enforced |

## Input validation (WSTG-INPV)

| ID | Test | Pass criteria |
|----|------|---------------|
| WSTG-INPV-01 | Reflected XSS | Payloads encoded/not reflected |
| WSTG-INPV-02 | Stored XSS | Stored payloads sanitized |
| WSTG-INPV-05 | SQL injection | Parameterized queries; errors generic |
| WSTG-INPV-11 | Code injection | No eval of user input |
| WSTG-INPV-12 | Command injection | No shell from user input |
| WSTG-INPV-19 | SSRF | Internal URLs blocked in fetchers |

## Configuration (WSTG-CONF)

| ID | Test | Pass criteria |
|----|------|---------------|
| WSTG-CONF-01 | Network infra | No admin ports public |
| WSTG-CONF-02 | Security headers | CSP, HSTS, X-Content-Type-Options present |
| WSTG-CONF-04 | HTTP methods | TRACE disabled; unnecessary methods blocked |
| WSTG-CONF-06 | Admin interfaces | Not publicly accessible |
| WSTG-CONF-07 | Error handling | No stack traces in responses |

## Business logic (WSTG-BUSL)

| ID | Test | Pass criteria |
|----|------|---------------|
| WSTG-BUSL-01 | Workflow bypass | Cannot skip payment/approval steps |
| WSTG-BUSL-02 | Race conditions | Double-submit doesn't duplicate charges |
| WSTG-BUSL-03 | Rate limits | Cannot brute-force coupons/OTP |

## Client-side (WSTG-CLNT)

| ID | Test | Pass criteria |
|----|------|---------------|
| WSTG-CLNT-01 | DOM XSS | Sinks sanitized |
| WSTG-CLNT-02 | CORS | No `*` with credentials |
| WSTG-CLNT-03 | CSP | Restrictive policy present |

## Minimum dynamic test set (when time-constrained)

1. WSTG-AUTHN-04 — auth bypass on 5 protected routes
2. WSTG-AUTHZ-04 — IDOR on 3 object types
3. WSTG-INPV-05 — SQLi on 3 input fields
4. WSTG-INPV-01 — XSS on 3 output points
5. WSTG-CONF-02 — security headers check
6. WSTG-SESS-02 — cookie attribute audit
7. WSTG-INPV-19 — SSRF on any URL-fetch feature

## Document when skipped

If the app cannot run, record: *"Phase 4 dynamic testing not performed — [reason].
Findings limited to static analysis and dependency scans."*
