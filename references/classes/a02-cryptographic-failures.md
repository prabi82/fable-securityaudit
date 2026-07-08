# A02:2021 — Cryptographic Failures

**OWASP:** A02 | **ASVS:** V2.x, V8.x, V9.x | **Proactive Control:** C2, C8

## What it is

Sensitive data exposed due to weak/missing encryption, bad TLS, hardcoded secrets,
weak password hashing, or transmitting secrets in cleartext.

## Hunt patterns

```
# Weak hashing
md5\(|sha1\(|password.*=.*(md5|sha1)
bcrypt.*rounds\s*[=:]\s*[1-9]\b

# Hardcoded secrets (also run scan.mjs)
(password|secret|api[_-]?key|private[_-]?key)\s*[:=]\s*['"][^'"]+['"]
AKIA[0-9A-Z]{16}
-----BEGIN (RSA |EC )?PRIVATE KEY-----

# TLS disabled
rejectUnauthorized\s*:\s*false
NODE_TLS_REJECT_UNAUTHORIZED
verify\s*=\s*False

# HTTP in production URLs
http://(?!localhost|127\.0\.0\.1)
```

## Checks

- [ ] Passwords hashed with bcrypt (cost ≥10), argon2id, or scrypt — never MD5/SHA1 alone
- [ ] PII/financial data encrypted at rest where required
- [ ] TLS 1.2+ enforced; HSTS header present
- [ ] Secrets in env/vault — not in source, not in client bundles
- [ ] JWT secrets strong (≥256 bits); not in frontend code
- [ ] Database connection strings not committed

## Dynamic tests

- Inspect TLS with SSL Labs or `openssl s_client`
- Check response headers for HSTS
- Search built JS bundles for API keys (`strings main.*.js | grep -i key`)

## Remediation

- Rotate any exposed secrets immediately (C2)
- Use platform secret managers (AWS Secrets Manager, Vault)
- bcrypt/argon2 for passwords; AES-256-GCM for field-level encryption
- Enforce HTTPS redirects; HSTS max-age ≥ 31536000

## ASVS references

- V2.4.1 — Password storage
- V9.1.1 — TLS for all sensitive connections
- V8.2.1 — Sensitive data encrypted at rest
