# A08:2021 — Software and Data Integrity Failures

**OWASP:** A08 | **ASVS:** V10.x, V12.x | **Proactive Control:** C6, C8

## What it is

Code/data integrity not verified: insecure deserialization, unsigned updates, CI/CD
pipeline tampering, compromised dependencies, client-side integrity trust.

## Hunt patterns

```
# Unsafe deserialization
pickle\.loads|yaml\.load(?!.*Loader)
unserialize\s*\(\s*\$
ObjectInputStream|readObject\s*\(
JSON\.parse.*req\.(body|query).*(?!schema|validate)

# CI/CD secrets exposure
secrets\.(AWS_|GITHUB_|password)
echo.*\$\{.*SECRET
curl.*-H.*Authorization.*\$

# Unsigned updates / no integrity
download.*(?!checksum|signature|hash)
npm install.*--ignore-scripts(?!.*documented)

# Supply chain
postinstall.*(curl|wget|eval)
```

## CI/CD checklist

- [ ] Secrets in CI use masked variables, not plaintext in YAML
- [ ] PR workflows don't expose production secrets to fork PRs
- [ ] Dependency lockfiles verified in CI
- [ ] Build artifacts signed or checksum-verified
- [ ] No auto-execution of untrusted scripts from dependencies without review

## Remediation

- Never deserialize untrusted data (C8)
- Use JSON schema validation on all API inputs
- Sign release artifacts; verify before deploy
- Pin CI action versions (@v4.1.0 not @main)
- Enable npm/composer audit in CI pipeline

## ASVS references

- V10.3.1 — Integrity protection of application code
- V12.1.1 — File upload integrity
