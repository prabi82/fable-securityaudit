# A07:2021 — Identification and Authentication Failures

**OWASP:** A07 | **ASVS:** V2.x, V3.x | **Proactive Control:** C7

## What it is

Weak authentication: credential stuffing, weak passwords, session fixation, broken
password recovery, missing MFA on privileged accounts, JWT mistakes.

## Hunt patterns

```
# Weak session config
(session|cookie).*secure\s*[:=]\s*false
sameSite.*none(?!.*secure)
maxAge.*(31536000|999999999)  # 1yr+ sessions

# JWT issues
jwt\.sign.*algorithm.*none
verify\s*:\s*false|ignoreExpiration
jsonwebtoken.*decode(?!.*verify)

# Password reset flaws
reset.*token.*(md5|uuid)(?!.*expire)
password.*reset.*email.*(found|exists|invalid user)

# Missing MFA on admin
(admin|dashboard).*(login|auth)(?!.*mfa|2fa|otp)
```

## Dynamic tests (WSTG-AUTHN)

- [ ] Brute force login — rate limit triggers
- [ ] Session invalid after logout
- [ ] New session ID after login (no fixation)
- [ ] Password reset token single-use and expires
- [ ] Account enumeration via login/reset messages
- [ ] JWT `alg:none` rejected
- [ ] Concurrent session policy (if required)

## MFA checklist (L2+)

- [ ] MFA available or required for admin accounts
- [ ] MFA bypass not possible via API parameter
- [ ] Backup codes stored hashed

## Remediation

- bcrypt/argon2 password hashing (C7)
- Rate limiting + lockout on auth endpoints
- Secure session cookies: HttpOnly, Secure, SameSite
- MFA for privileged access
- OAuth: validate state param, strict redirect_uri
- Short-lived access tokens + refresh rotation

## ASVS references

- V2.1.1 — Password security
- V3.2.1 — Session binding
- V3.3.1 — Session timeout
