# Stack pack: Python / Django / Flask

## Detection signals

- `requirements.txt`, `pyproject.toml`, `Pipfile`, `manage.py`, `app.py`
- Django: `settings.py`, `urls.py`; Flask: `blueprints`

## Where things live

| Concern | Location |
|---------|----------|
| Routes | Django: `urls.py`, views; Flask: `@app.route`, blueprints |
| Auth | Django: `@login_required`, permissions; Flask-Login, JWT extensions |
| Config | `settings.py`, `.env`, `config.py` |
| DB | Django ORM, SQLAlchemy, raw cursor |
| Templates | Jinja2, Django templates |

## Recommended scanners

```bash
pip-audit -r requirements.txt
bandit -r .
safety check
node scripts/scan.mjs .
```

## Framework footguns

1. **`DEBUG = True`** in production settings
2. **`SECRET_KEY`** hardcoded or committed
3. **`pickle.loads` / `yaml.load`** on untrusted data
4. **Raw SQL** — `cursor.execute(f"SELECT ... {user_input}")`
5. **Django:** missing `@permission_required`; queryset without user filter
6. **Flask:** `app.secret_key` weak; session without Secure cookie
7. **`|safe` in templates** — XSS
8. **Mass assignment** — `Model(**request.json)` without field allowlist
9. **SSTI** — user input in Jinja2 templates rendered with `render_template_string`
10. **CORS** — `CORS(app, origins="*")` on authenticated API

## Hunt patterns

```
DEBUG\s*=\s*True
SECRET_KEY\s*=
pickle\.loads|yaml\.load\(
cursor\.execute\s*\(\s*f['"]
render_template_string
\|safe
@csrf_exempt
CORS\(.*origins.*\*
```

## Safe patterns

- `DEBUG=False` in production; env-based settings
- Django ORM / SQLAlchemy parameterized queries
- `yaml.safe_load`; JSON only for API deserialization
- `@permission_required` / DRF `permission_classes`
- CSRF middleware enabled; `@csrf_exempt` audited individually

## ASVS focus

V5 (ORM/injection), V4 (Django permissions), V14 (DEBUG/settings)
