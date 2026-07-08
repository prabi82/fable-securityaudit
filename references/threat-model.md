# Threat model worksheet

Complete in Phase 1 before manual review. Record output in the audit report header.

## 1. Application summary

| Field | Value |
|-------|-------|
| Application name | |
| Purpose | |
| Deployment target | (Vercel, VPS, on-prem, app stores) |
| URL / environment tested | |
| Detected stack(s) | |

## 2. Data classification

Check all that apply:

- [ ] **Public** — marketing content only
- [ ] **Internal** — business data, not PII
- [ ] **PII** — names, emails, phone, addresses, national IDs
- [ ] **Financial** — payments, invoices, bank details (PCI scope?)
- [ ] **Health** — medical records (HIPAA/PHI scope?)
- [ ] **Credentials** — passwords, tokens, API keys stored/processed
- [ ] **Authentication factors** — MFA seeds, biometric references

**Highest classification:** _______________

## 3. Threat actors

| Actor | Capability | Motivation |
|-------|------------|------------|
| Anonymous internet user | Public endpoints, credential stuffing | Data theft, defacement, fraud |
| Authenticated customer/user | Valid account, API access | IDOR, privilege escalation, abuse |
| Malicious insider | Employee/admin access | Data exfiltration, sabotage |
| Partner/integration | API keys, webhooks | Supply chain, SSRF |
| Automated bot | Scraping, brute force | Spam, resource exhaustion |

## 4. Trust boundaries

Draw or list boundaries:

```
[Browser/Mobile App] → [API/Web Server] → [Database]
                              ↓
                    [Third-party APIs: payment, email, storage]
```

For each boundary, note:
- Authentication mechanism
- Encryption in transit (TLS?)
- What data crosses the boundary

## 5. Attack surface inventory

| Surface | Path/Endpoint | Auth required? | Data sensitivity |
|---------|---------------|----------------|------------------|
| | | | |

Include: login, signup, password reset, file upload, admin panel, API routes, webhooks, cron jobs.

## 6. ASVS level selection

| Level | Select if… | Selected? |
|-------|------------|-----------|
| **L1** | Internal low-risk, no sensitive data | |
| **L2** | PII or business transactions (**default**) | |
| **L3** | Financial, health, regulated, high-value | |

**Chosen level:** L___

**Rationale:** _______________

## 7. Severity scoping rules (for this app)

Document adjustments applied during audit:

- Public endpoints handling ______ → findings +1 priority
- Admin panel behind MFA + VPN → findings −1 priority where applicable
- Staging-only testing limitations → dynamic tests marked N/A

## 8. Out of scope / limitations

- [ ] No access to production — tested staging only
- [ ] No source code — black-box only
- [ ] No mobile binary — source review only
- [ ] Time-boxed audit — classes deprioritized: _______________

Record honestly — limitations affect verdict confidence.
