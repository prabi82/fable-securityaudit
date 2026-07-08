# CVSS 3.1 severity scoring

Every confirmed finding gets a CVSS 3.1 base score and vector string.

## Severity bands

| Score | Severity | Production impact |
|-------|----------|---------------------|
| 9.0 – 10.0 | Critical | NO-GO until fixed |
| 7.0 – 8.9 | High | NO-GO unless mitigated + fix ≤ 14 days |
| 4.0 – 6.9 | Medium | CONDITIONAL GO acceptable with plan |
| 0.1 – 3.9 | Low | Track in backlog |
| 0.0 | Info | Best practice, no direct exploit |

## Base metric cheat sheet

### Attack Vector (AV)
- **N** Network — exploitable remotely (most web vulns)
- **A** Adjacent — same network/VPN
- **L** Local — requires local access
- **P** Physical — requires physical device access

### Attack Complexity (AC)
- **L** Low — repeatable without special conditions
- **H** High — race conditions, social engineering, timing

### Privileges Required (PR)
- **N** None — unauthenticated attacker
- **L** Low — basic user account
- **H** High — admin privileges

### User Interaction (UI)
- **N** None — fully automated exploit
- **R** Required — victim must click/link

### Scope (S)
- **U** Unchanged — impact stays in vulnerable component
- **C** Changed — impacts other components (e.g. SSRF → internal network)

### Impact (C/I/A)
- **N** None, **L** Low, **H** High — Confidentiality, Integrity, Availability

## Common web vulnerability vectors

| Vulnerability | Typical vector | Typical score |
|---------------|----------------|---------------|
| Unauthenticated SQLi on public form | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H | 9.8 Critical |
| Stored XSS (authenticated admin) | AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N | 6.1 Medium |
| IDOR on user profile (auth required) | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N | 6.5 Medium |
| Missing HSTS | AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N | 3.7 Low |
| Verbose stack trace in prod | AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N | 5.3 Medium |
| Hardcoded AWS key in repo | AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H | 10.0 Critical |
| Outdated lib with known RCE (if reachable) | Varies — check NVD CVSS | Use NVD score |

## Scoping adjustments (document in finding)

Phase 1 threat model may adjust **final priority** without changing CVSS base score:

- Public endpoint + sensitive data → bump **fix priority**, not CVSS
- Mitigation in place (WAF blocking) → note in finding; score unchanged

## Vector format

```
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N
Score: 9.1 (Critical)
```

Use [NIST CVSS Calculator](https://nvd.nist.gov/vuln-metrics/cvss/v3-calculator) to validate.

## Report requirement

Every finding except Info must include both score and full vector string.
