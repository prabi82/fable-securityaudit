# Anthropic skill index — fable-securityaudit mapping

Curated skills from [Anthropic Cybersecurity
Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) mapped to fable-securityaudit
phases and OWASP Top 10 classes.

## Phase 0 — Recon / stack detection

| fable-securityaudit | Anthropic skill |
|---------------------|-----------------|
| Attack surface | `performing-api-inventory-and-discovery` |
| Tech fingerprint | `performing-subdomain-enumeration-with-subfinder` (if URLs in scope) |
| Serverless / cloud stack | `performing-serverless-function-security-review`, `securing-serverless-functions` |

## Phase 1 — Threat model + ASVS

| fable-securityaudit | Anthropic skill |
|---------------------|-----------------|
| Threat modeling | `performing-threat-modeling-with-owasp-threat-dragon` |
| NIST CSF alignment | `performing-nist-csf-maturity-assessment` |
| Risk assessment | `triaging-vulnerabilities-with-ssvc-framework` |

## Phase 2 — Automated scanning

| fable / OWASP | Anthropic skill | Phase 2 use |
|---------------|-----------------|-------------|
| A06 vulnerable components | `performing-sca-dependency-scanning-with-snyk`, `scanning-iac-and-images-with-trivy`, `scanning-containers-with-trivy-in-cicd` | Dependency + container scan |
| A06 / infra | `performing-web-application-scanning-with-nikto`, `performing-vulnerability-scanning-with-nessus`, `performing-authenticated-vulnerability-scan`, `performing-agentless-vulnerability-scanning` | DAST/network supplement |
| A06 prioritization | `performing-cve-prioritization-with-kev-catalog`, `implementing-epss-score-for-vulnerability-prioritization` | Triage scan noise |
| SAST (white box) | `implementing-semgrep-for-custom-sast-rules`, `implementing-github-advanced-security-for-code-scanning` | Source scan |
| Secrets / A02 | `testing-for-sensitive-data-exposure` | Config/response leak patterns |
| IaC / A05 | `implementing-infrastructure-as-code-security-scanning` | Terraform/K8s/Dockerfile |

Run fable `scripts/scan.mjs` first; Anthropic skills add tool-specific depth.

## Phase 3 — Manual review by OWASP class

| fable class | Anthropic skills (testing / assessment) |
|-------------|----------------------------------------|
| **A01** Broken Access Control | `testing-for-broken-access-control`, `testing-api-for-broken-object-level-authorization`, `exploiting-broken-function-level-authorization`, `performing-directory-traversal-testing` |
| **A02** Cryptographic Failures | `performing-cryptographic-audit-of-application`, `testing-jwt-token-security`, `testing-for-json-web-token-vulnerabilities` |
| **A03** Injection | `exploiting-sql-injection-vulnerabilities`, `performing-second-order-sql-injection`, `testing-for-xss-vulnerabilities`, `testing-for-xxe-injection-vulnerabilities`, `exploiting-api-injection-vulnerabilities` |
| **A04** Insecure Design | `testing-for-business-logic-vulnerabilities`, `performing-threat-modeling-with-owasp-threat-dragon` |
| **A05** Security Misconfiguration | `performing-security-headers-audit`, `testing-cors-misconfiguration`, `securing-serverless-functions` |
| **A06** Vulnerable Components | `performing-sca-dependency-scanning-with-snyk`, `implementing-patch-management-workflow` |
| **A07** Auth Failures | `testing-oauth2-implementation-flaws`, `testing-api-authentication-weaknesses`, `performing-jwt-none-algorithm-attack`, `exploiting-jwt-algorithm-confusion-attack` |
| **A08** Integrity Failures | `verifying-build-provenance-with-slsa-sigstore`, `implementing-code-signing-for-artifacts` |
| **A09** Logging / Monitoring | `implementing-web-application-logging-with-modsecurity`, `triaging-security-alerts-in-splunk` |
| **A10** SSRF | `performing-ssrf-vulnerability-exploitation` |

### API Top 10 (Phase 3 supplement)

| fable ref | Anthropic skills |
|-----------|------------------|
| `references/owasp/api-top10-2023.md` | `testing-api-security-with-owasp-top-10`, `conducting-api-security-testing`, `testing-api-for-mass-assignment-vulnerability`, `exploiting-excessive-data-exposure-in-api`, `performing-graphql-security-assessment`, `testing-websocket-api-security` |

### Mobile / MASVS (Phase 3–4)

| fable ref | Anthropic skills |
|-----------|------------------|
| `references/owasp/masvs-mobile.md` | `conducting-mobile-app-penetration-test`, `performing-ios-app-security-assessment`, `testing-mobile-api-authentication`, `testing-android-intents-for-vulnerabilities` |

## Phase 4 — Dynamic testing (WSTG)

Use fable `references/owasp/wstg-methodology.md` for test IDs; load Anthropic skills for execution:

| WSTG area | Anthropic skills |
|-----------|------------------|
| Auth / session | `testing-jwt-token-security`, `performing-csrf-attack-simulation`, `testing-oauth2-implementation-flaws` |
| AuthZ / IDOR | `testing-for-broken-access-control`, `testing-api-for-broken-object-level-authorization` |
| Input / XSS / SQLi | `testing-for-xss-vulnerabilities-with-burpsuite`, `exploiting-sql-injection-vulnerabilities` |
| Client | `testing-cors-misconfiguration`, `performing-content-security-policy-bypass` |
| Full web assessment | `performing-web-application-penetration-test` |

Audit dynamic tests are **confirmatory** — prove control failures with minimal impact (align
with safe testing; full exploitation belongs in fable-pentest).

## Phase 5 — Infrastructure

| fable Phase 5 | Anthropic skills |
|---------------|------------------|
| Cloud misconfig | `implementing-cloud-vulnerability-posture-management` |
| Container/K8s | `scanning-containers-with-trivy-in-cicd`, skills under `container-security` subdomain |
| Headers / TLS | `performing-security-headers-audit`, `performing-cryptographic-audit-of-application` |

Search: `node scripts/find-anthropic-skill.mjs ... --subdomain cloud-security`

## Phase 6 — Report + remediation

| fable-securityaudit | Anthropic skill |
|---------------------|-----------------|
| CVSS scoring | `prioritizing-vulnerabilities-with-cvss-scoring` |
| Triage / prioritization | `performing-web-application-vulnerability-triage`, `triaging-vulnerabilities-with-ssvc-framework`, `performing-asset-criticality-scoring-for-vulns` |
| Remediation tracking | `building-vulnerability-dashboard-with-defectdojo`, `implementing-vulnerability-remediation-sla` |

Map remediation advice to fable `references/remediation-playbook.md` + OWASP Proactive Controls.
Use Anthropic **implementing-** skills as detailed fix procedures (hardening, not exploitation).

## Remediation-oriented skills (by OWASP class)

| Class | Anthropic implementing- skills (examples) |
|-------|-------------------------------------------|
| A01 | `implementing-api-gateway-security-controls`, `implementing-zero-trust-for-saas-applications` |
| A03 | `implementing-semgrep-for-custom-sast-rules`, `implementing-api-schema-validation-security` |
| A05 | `implementing-infrastructure-as-code-security-scanning`, `scanning-iac-and-images-with-trivy` |
| A06 | `implementing-patch-management-workflow`, `performing-sca-dependency-scanning-with-snyk` |
| A07 | `implementing-api-key-security-controls`, `implementing-api-rate-limiting-and-throttling` |
| A08 | `implementing-code-signing-for-artifacts`, `verifying-build-provenance-with-slsa-sigstore` |
| A09 | `implementing-web-application-logging-with-modsecurity`, `implementing-runtime-application-self-protection` |

## Subdomains for extended coverage

| Subdomain | Skills | Audit use |
|-----------|--------|-----------|
| devsecops | 18 | SAST, CI/CD, IaC, threat modeling |
| vulnerability-management | 25 | Scanning, triage, SLAs |
| web-application-security | 42 | OWASP class deep testing |
| api-security | 28 | API Top 10 |
| cloud-security | 66 | Phase 5 infra |
| container-security | 33 | Docker/K8s |
| supply-chain-security | 8 | A08 integrity |
| compliance-governance | 9 | ASVS / NIST alignment |

```bash
node scripts/find-anthropic-skill.mjs /path/to/Anthropic-Cybersecurity-Skills --subdomain devsecops
node scripts/find-anthropic-skill.mjs /path/to/Anthropic-Cybersecurity-Skills --query "asvs"
```
