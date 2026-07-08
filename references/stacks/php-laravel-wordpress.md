# Stack pack: PHP / Laravel / WordPress

## Detection signals

- `composer.json`, `wp-config.php`, `artisan`, `wp-content/`
- `.php` files with `<?php`

## Where things live

| Concern | Location |
|---------|----------|
| Routes | Laravel: `routes/web.php`, `routes/api.php`; WP: rewrite rules, `functions.php` |
| Auth | Laravel: `auth` middleware, Sanctum/Passport; WP: `wp_login`, capabilities |
| Config | `.env`, `wp-config.php`, `config/*.php` |
| DB | Eloquent, `$wpdb`, raw PDO |
| Uploads | `storage/app/public`, `wp-content/uploads/` |

## Recommended scanners

```bash
composer audit
phpstan --level=max (security extensions)
wpscan --url <site> (WordPress only)
node scripts/scan.mjs .
```

## Framework footguns

1. **Raw SQL with `$_GET`/`$_POST`** — `$wpdb->query("SELECT ... ".$_GET['id'])`
2. **Missing `current_user_can()`** on AJAX handlers and REST routes
3. **Mass assignment** — `User::create($request->all())` without `$fillable` guard
4. **Unserialize on user input** — PHP object injection
5. **File upload** — PHP execution in uploads dir (`.htaccess` missing)
6. **WordPress:** outdated plugins/themes (primary attack vector)
7. **WordPress:** `xmlrpc.php` enabled — brute force amplification
8. **WordPress:** `DISALLOW_FILE_EDIT` not set
9. **Laravel:** debug mode (`APP_DEBUG=true`) in production
10. **CSRF** — `@csrf` missing on forms; API routes without Sanctum

## Hunt patterns

```
\$_(GET|POST|REQUEST|COOKIE)
\$wpdb->(query|get_results|prepare)
eval\s*\(|assert\s*\(
unserialize\s*\(
include\s*\(\s*\$
move_uploaded_file
wp_ajax_nopriv_
```

## Safe patterns

- `$wpdb->prepare()` / Eloquent query builder
- `$request->validate()` with explicit rules
- `$fillable` / `$guarded` on models
- `Storage::disk('s3')` with private ACL
- WordPress: minimal plugins, auto-updates, WPSCAN monitoring

## ASVS focus

V3 (session), V4 (capabilities), V5 (prepared statements), V12 (file upload)
