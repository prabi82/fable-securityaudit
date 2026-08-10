# MUSCAT browser notes — 2026-08-10 (Asia/Muscat)

## Reachability
- Live site reachable via browser (Cloudflare challenge often auto-passed in real browser; datacenter curl frequently 403 `cf-mitigated: challenge` on HTML routes).
- Apex `muscatairport.co.om` and `www` both serve content; `/ar` confirmed on `www` with HTTPS lock.

## Public pages
- `/` — legitimate Muscat International Airport portal; flight status (Arrivals/Departures); no gambling/SEO spam brands.
- `/en` — English content OK.
- `/ar` — Arabic RTL OK; Google Translate offer observed.

## Admin exposure (critical delta vs 2026-08-03)
- `/musdmin/` → Yii-style **Not Found (#404)** with airport chrome — **no** Sign In / LoginForm / reCAPTCHA / yii.js.
- `/musdmin` (no slash) → **404**, **no** redirect loop to `/backend/web/site/.../login`.
- `/backend/web/site/login` → **404**, no login form, no redirect loop.

## Screenshots
- Homepage: `screenshots/97db9.webp`, `68fc3.webp`, `b8f1c.webp`
- `/en`: `e9abd.webp` / `aa189.webp` (if present)
- `/ar`: `b76be.webp`
- `/musdmin/`: `10a6b.webp`
- `/musdmin`: `7fca1.webp`
- `/backend/web/site/login`: `7622c.webp`
- DevTools: `88de9.webp`, `bbc17.webp`, `cb3d4.webp`

## Cookies (origin HTML path)
- From `/.well-known/security.txt` 404 response Set-Cookie: `advanced-frontend`, `_csrf-frontend` with `Secure; HttpOnly; SameSite=Lax`.
