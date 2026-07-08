# A04:2021 — Insecure Design

**OWASP:** A04 | **ASVS:** V11.x | **Proactive Control:** C4

## What it is

Missing or flawed security controls at the design level — not implementation bugs but
architectural gaps: no rate limits, trusting client-side validation, business logic
flaws, missing threat modeling.

## Hunt patterns (logic, not grep)

```
# Client-only validation
if\s*\(.*\)\s*return.*//.*(validate|check).*(client|frontend)
// TODO.*(rate.?limit|throttle)

# Trusting client-supplied prices/roles
(total|price|amount|role|discount).*(req\.body|params|query)
hidden.*input.*(price|role)

# Missing anti-automation
(otp|verify|reset|coupon|book|reserve).*(post|route)
# — no rate limit middleware nearby
```

## Business logic review checklist

- [ ] Can users skip workflow steps? (pay after confirm without payment)
- [ ] Race conditions on limited resources? (double booking, double coupon)
- [ ] Negative quantities/prices accepted?
- [ ] Password reset reveals account existence?
- [ ] OTP/code brute-forceable without lockout?
- [ ] File upload allows unlimited size/type?
- [ ] Admin actions lack confirmation/audit?

## Threat model gaps (Phase 1)

Document if missing:

- No documented trust boundaries
- No abuse cases considered (scraping, credential stuffing, spam)
- Security requirements not in user stories

## Remediation

- Threat model for new features (C4)
- Rate limiting on auth, OTP, booking, payment endpoints
- Server-side validation of all business rules (prices, inventory, roles)
- Idempotency keys for payment/booking flows
- CAPTCHA or proof-of-work on high-abuse public forms

## ASVS references

- V11.1.1 — Business logic flow integrity
- V13.2.1 — REST API anti-automation
