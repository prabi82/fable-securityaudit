# Remediation playbook

Fix patterns keyed to OWASP Proactive Controls. Use in Phase 6 remediation sections.

## C1 — Access control

### IDOR / BOLA
```typescript
// Before — vulnerable
const order = await db.order.findUnique({ where: { id: params.id } });

// After — ownership check
const order = await db.order.findFirst({
  where: { id: params.id, userId: session.user.id },
});
if (!order) return Response.json({ error: "Not found" }, { status: 404 });
```

### Missing route auth (Next.js)
```typescript
export async function GET(req: Request) {
  const session = await auth();
  if (!session) return Response.json({ error: "Unauthorized" }, { status: 401 });
  // ...
}
```

### CSRF (cookie-based sessions)
- Use CSRF tokens on all state-changing forms
- SameSite=Lax/Strict on session cookies
- For APIs: require custom header (`X-Requested-With`) or use Bearer tokens

## C2 — Cryptography

### Password hashing
```typescript
import bcrypt from "bcryptjs";
const hash = await bcrypt.hash(password, 12);
const valid = await bcrypt.compare(password, hash);
```

### Secrets management
- Move hardcoded keys to env vars / secret manager
- Rotate immediately if found in git history
- Never prefix sensitive values with `NEXT_PUBLIC_`

### TLS / HSTS
```
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
```

## C3 — Input validation

### Parameterized queries
```typescript
// Prisma — safe
await prisma.$queryRaw`SELECT * FROM users WHERE id = ${userId}`;

// Never
await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE id = ${userId}`);
```

### XSS prevention
```tsx
// React — default escaping is safe; avoid:
<div dangerouslySetInnerHTML={{ __html: userInput }} />
// If HTML required:
import DOMPurify from "isomorphic-dompurify";
<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userInput) }} />
```

### Validation schema (Zod)
```typescript
const schema = z.object({
  email: z.string().email(),
  name: z.string().min(1).max(100),
});
const parsed = schema.safeParse(body);
if (!parsed.success) return Response.json({ error: parsed.error }, { status: 400 });
```

## C4 — Secure design

### Rate limiting
```typescript
// Upstash / middleware example
if (await ratelimit.limit(ip)) {
  return Response.json({ error: "Too many requests" }, { status: 429 });
}
```
Apply to: login, OTP, password reset, booking, payment, contact forms.

### Business logic
- Never trust client-supplied prices, roles, or discounts
- Use server-side inventory checks with transactions/locks
- Idempotency keys on payment endpoints

## C5 — Configuration

### Security headers (Next.js middleware)
```typescript
response.headers.set("X-Content-Type-Options", "nosniff");
response.headers.set("X-Frame-Options", "DENY");
response.headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
response.headers.set("Content-Security-Policy", "default-src 'self'; ...");
```

### Production hardening
- `DEBUG=false`, `NODE_ENV=production`
- Disable GraphQL introspection in prod
- Remove `/swagger` from public internet

## C6 — Dependency patching

```bash
npm audit fix
npm update {package}
# For breaking updates — pin minimum safe version in package.json
```

Add to CI:
```yaml
- run: npm audit --audit-level=high
- run: node scripts/scan.mjs .
```

## C7 — Authentication

### Session cookies
```
Set-Cookie: session=...; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=3600
```

### JWT
- Use RS256 or HS256 with strong secret (≥256 bits)
- Reject `alg: none`
- Short expiry (15min access + refresh rotation)
- Validate issuer, audience, expiry

### MFA
- Require TOTP/WebAuthn for admin accounts
- Rate-limit OTP verification (5 attempts / 15 min)

## C8 — Data protection

- Encrypt PII at rest (AES-256-GCM field-level or disk encryption)
- Mask in logs: `email: u***@example.com`
- Minimize data collection — delete when no longer needed

## C9 — Logging

```typescript
logger.info("AUTH_FAIL", { userId, ip, userAgent, correlationId });
// Never log: password, full token, credit card
```

Alert on: >10 auth failures/min/IP, admin role changes, mass data export.

## C10 — Error handling

```typescript
// Production
return Response.json({ error: "Internal server error" }, { status: 500 });
// Log full error server-side only
logger.error("Unhandled exception", { err, correlationId });
```

## SSRF prevention

```typescript
function isAllowedUrl(url: string): boolean {
  const parsed = new URL(url);
  if (!["https:"].includes(parsed.protocol)) return false;
  const blocked = /^(127\.|10\.|172\.(1[6-9]|2|3[01])\.|192\.168\.|169\.254\.)/;
  if (blocked.test(parsed.hostname)) return false;
  return ALLOWLIST.has(parsed.hostname);
}
```

## Verification after fix

For each remediation, document:
1. Code review confirms fix merged
2. Dynamic retest passes (WSTG ID)
3. Grep pattern returns zero matches
4. Dependency scanner clean
