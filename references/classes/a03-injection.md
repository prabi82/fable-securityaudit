# A03:2021 — Injection

**OWASP:** A03 | **ASVS:** V5.x | **Proactive Control:** C3

## What it is

Untrusted data sent to an interpreter: SQL, NoSQL, OS commands, LDAP, XPath, template
engines, or XSS (HTML/JS context injection).

## Hunt patterns

```
# SQL concatenation
(query|execute|raw)\(`.*\$\{
(query|execute)\(['"].*\+
\.raw\s*\(\s*[`'"].*\$\{
mysqli_query.*\$
\$wpdb->query\s*\(\s*['"].*\$

# NoSQL injection
\$where.*\$req
find\s*\(\s*\{.*req\.(body|query)

# Command injection
exec\s*\(|spawn\s*\(|system\s*\(
child_process\.(exec|execSync)
shell_exec|passthru|proc_open

# XSS sinks
dangerouslySetInnerHTML|innerHTML\s*=|document\.write
v-html|\.html\(
echo\s+\$_(GET|POST|REQUEST)
\{!!\s*\$
```

## Trace methodology

For each input surface (forms, query params, headers, file names):

1. Find handler — where is input read?
2. Is it validated/sanitized?
3. Where does it flow — DB query, shell, HTML output, email template?
4. Confirm exploitability with safe test payload in Phase 4

## Safe test payloads (Phase 4 only, authorized scope)

- SQL: `' OR '1'='1` — expect generic error or no effect, not data dump
- XSS: `<script>alert(1)</script>` — expect encoding, not execution
- CMD: `; id` in filename fields — expect rejection

## Remediation

- Parameterized queries / ORM — never string concat (C3)
- Context-aware output encoding (HTML, JS, URL, CSS)
- Allowlist validation for enums, IDs, filenames
- Use `safe_load` for YAML; avoid `eval`, `pickle.loads` on untrusted data

## ASVS references

- V5.1.1 — Input validation
- V5.2.1 — Output encoding
- V5.3.4 — Parameterized database queries
