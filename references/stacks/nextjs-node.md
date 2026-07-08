# Stack pack: Next.js / Node.js

## Detection signals

- `package.json` with `next`, `react`
- `src/app/` or `pages/` directory
- `next.config.ts` / `next.config.js`
- `middleware.ts`

## Where things live

| Concern | Location |
|---------|----------|
| Routes / API | `src/app/api/**/route.ts`, `src/app/**/page.tsx`, Server Actions (`"use server"`) |
| Auth | `middleware.ts`, NextAuth config, Clerk/Auth0 integration, custom JWT in cookies |
| Env secrets | `.env.local`, `.env` — must NOT be committed |
| Middleware | `src/middleware.ts` — auth, headers, rate limits |
| DB | Prisma (`schema.prisma`), Drizzle, raw `pg`/`mysql2` |
| Config | `next.config.ts` — headers, redirects, images domains |

## Recommended scanners

```bash
npm audit
npm audit --production
node scripts/scan.mjs .
npx osv-scanner -r .
```

## Framework footguns

1. **Server Actions without auth** — any `"use server"` function callable without session check
2. **Route handlers open by default** — `export async function GET()` with no auth
3. **Middleware gaps** — matcher excludes `/api/admin` paths
4. **`dangerouslySetInnerHTML`** without DOMPurify
5. **Unvalidated `params`/`searchParams`** in Server Components passed to queries
6. **Missing `server-only`** import on server modules imported by client bundles
7. **Over-broad `images.remotePatterns`** — SSRF via image optimizer
8. **Env vars prefixed `NEXT_PUBLIC_`** exposing secrets to browser
9. **Edge runtime** limitations — secrets in edge config logged
10. **API routes without rate limiting** on auth/booking endpoints

## Hunt patterns

```
"use server"
export async function (GET|POST|PUT|DELETE|PATCH)
(params|searchParams)\.
process\.env\.NEXT_PUBLIC_
dangerouslySetInnerHTML
prisma\.\$queryRaw|\.queryRawUnsafe
middleware.*matcher
```

## Safe patterns

- Auth check at top of every route handler and server action
- Zod/Valibot validation on all inputs
- Prisma parameterized queries — never `$queryRaw` with user input
- `next/headers` cookies for session; HttpOnly flags
- Security headers in `next.config.ts` or middleware
- Rate limiting via `@upstash/ratelimit` or middleware

## ASVS focus for this stack

V4 (access control on route handlers), V5 (Zod validation), V13 (API routes), V14 (headers in config)
