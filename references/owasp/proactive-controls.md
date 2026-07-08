# OWASP Proactive Controls — remediation framing

Use in Phase 6 to frame fixes as **positive controls**, not just "don't do X."

| # | Control | Maps to | Fix pattern |
|---|---------|---------|-------------|
| C1 | Implement access control | A01, API1, API5 | Server-side authz on every route; deny by default; RBAC/ABAC |
| C2 | Use cryptographic controls | A02 | TLS 1.2+, bcrypt/argon2 passwords, encrypt PII at rest, secrets in vault |
| C3 | Validate input | A03 | Allowlists, parameterized queries, context-aware output encoding |
| C4 | Design for security | A04 | Threat model, rate limits, anti-automation, business logic review |
| C5 | Secure configuration | A05 | Harden defaults, security headers, disable debug in prod, least privilege IAM |
| C6 | Patch dependencies | A06 | Automated scanning in CI, pin versions, SLA for critical CVEs |
| C7 | Authenticate correctly | A07 | MFA for admin, secure session mgmt, OAuth best practices, no JWT alg=none |
| C8 | Protect data everywhere | A02, A09 | Minimize collection, mask in logs, secure backups |
| C9 | Implement logging & monitoring | A09 | Auth failures, admin actions, anomaly alerts, SIEM integration |
| C10 | Handle errors safely | A05 | Generic user messages; log details server-side only |

## Remediation template (per finding)

```
Remediation: [Concrete code/config change]
Proactive Control: C# — [control name]
ASVS: Vx.x.x
Verification: [How to confirm fix — test case or grep that should return zero]
```

## Priority alignment

| Finding severity | Proactive control urgency |
|------------------|---------------------------|
| Critical | C1/C3/C7 immediate — block production |
| High | Fix within 14 days; interim mitigation required for CONDITIONAL GO |
| Medium | Fix within 30 days or documented risk acceptance |
| Low/Info | Backlog; fix in next release |

## References

- [OWASP Proactive Controls v3](https://owasp.org/www-project-proactive-controls/)
