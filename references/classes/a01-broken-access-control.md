# A01:2021 — Broken Access Control

**OWASP:** A01 | **ASVS:** V4.x | **Proactive Control:** C1

## What it is

Users act outside intended permissions: accessing others' data (IDOR/BOLA), reaching
admin functions, bypassing authorization via parameter tampering, or abusing CORS.

## Hunt patterns (all stacks)

```
# Missing auth middleware on routes
(route\.(get|post|put|delete|patch)|router\.(get|post)|app\.(get|post)|export async function (GET|POST))

# User-controlled ID in queries without ownership check
(params|query|body)\.(id|userId|orderId|uuid)
(findById|findOne|get\().*(params|req\.(query|body|params))

# Role checks only client-side
(role|isAdmin|permissions)\s*===
localStorage\.(getItem|setItem).*(role|admin)

# Insecure direct object references
\/api\/\w+\/\$\{
\/users\/\$\{.*id
```

## Stack-specific (see stack pack)

- **Next.js:** Server actions without auth; route handlers missing session check; `middleware.ts` gaps
- **PHP/WP:** Missing `current_user_can()`; direct `$_GET['id']` in queries
- **Django:** Missing `@permission_required`; queryset without `.filter(user=request.user)`
- **Spring:** Missing `@PreAuthorize`; `@CrossOrigin(origins="*")` on sensitive endpoints

## Dynamic tests (WSTG-AUTHZ-02, AUTHZ-04)

1. Access `/admin`, `/api/admin/*` as regular user → expect 403
2. Change object ID in URL/body → expect 403 or empty (not other user's data)
3. Remove auth header/cookie → expect 401 on protected routes
4. HTTP method tampering: POST where only GET expected on sensitive ops

## False positives

- Public resources intentionally unauthenticated (document as accepted)
- ID in URL for public slugs (blog posts) — verify no private fields leaked

## Remediation

- Enforce authorization **server-side on every request** (C1)
- Object-level checks: `resource.ownerId === session.userId`
- Function-level checks: role/permission matrix per endpoint
- Deny by default; explicit allow lists
- CSRF tokens on cookie-authenticated state changes

## ASVS references

- V4.1.1 — Access control enforced server-side
- V4.1.3 — Deny by default
- V4.1.5 — Object-level authorization
