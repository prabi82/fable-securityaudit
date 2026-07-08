#!/usr/bin/env node
/**
 * fable-securityaudit baseline scanner — dependency-free Phase 2 helper.
 * Usage: node scripts/scan.mjs [project-root]
 * Emits JSON to stdout; writes findings stub to SECURITY-AUDIT-FINDINGS.json
 */

import { readFileSync, readdirSync, statSync, writeFileSync, existsSync } from "node:fs";
import { join, relative, extname } from "node:path";

const root = process.argv[2] ? process.argv[2].replace(/\\/g, "/") : process.cwd();
const SKIP_DIRS = new Set([
  "node_modules", ".git", ".next", "dist", "build", "vendor", "coverage",
  ".turbo", ".cache", "__pycache__", "target", "bin", "obj",
]);
const TEXT_EXT = new Set([
  ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte",
  ".py", ".php", ".rb", ".go", ".java", ".kt", ".cs", ".sql",
  ".json", ".yaml", ".yml", ".toml", ".xml", ".env", ".env.example",
  ".md", ".sh", ".ps1", ".dockerfile", ".gradle", ".properties",
]);
const MAX_FILE_BYTES = 512 * 1024;

const SECRET_PATTERNS = [
  { id: "aws-access-key", re: /\bAKIA[0-9A-Z]{16}\b/g, owasp: "A02", severity: "Critical" },
  { id: "aws-secret-ish", re: /aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*['"]?[A-Za-z0-9/+=]{20,}/gi, owasp: "A02", severity: "Critical" },
  { id: "private-key", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, owasp: "A02", severity: "Critical" },
  { id: "generic-api-key", re: /(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret)\s*[:=]\s*['"][^'"\s]{8,}['"]/gi, owasp: "A02", severity: "High" },
  { id: "password-assignment", re: /(?:password|passwd|pwd)\s*[:=]\s*['"][^'"\s]{4,}['"]/gi, owasp: "A02", severity: "High" },
  { id: "connection-string", re: /(?:mongodb(\+srv)?|postgres(ql)?|mysql|redis):\/\/[^\s'"]+/gi, owasp: "A02", severity: "High" },
  { id: "jwt-token", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, owasp: "A02", severity: "Medium" },
  { id: "slack-token", re: /xox[baprs]-[0-9A-Za-z-]{10,}/g, owasp: "A02", severity: "High" },
  { id: "github-token", re: /gh[pousr]_[A-Za-z0-9_]{20,}/g, owasp: "A02", severity: "High" },
  { id: "stripe-key", re: /sk_(live|test)_[A-Za-z0-9]{10,}/g, owasp: "A02", severity: "Critical" },
];

const RISKY_API_PATTERNS = [
  { id: "eval", re: /\beval\s*\(/g, owasp: "A03", severity: "High", note: "Code injection sink" },
  { id: "dangerouslySetInnerHTML", re: /dangerouslySetInnerHTML/g, owasp: "A03", severity: "Medium", note: "XSS sink — verify sanitization" },
  { id: "innerHTML-assign", re: /\.innerHTML\s*=/g, owasp: "A03", severity: "Medium", note: "DOM XSS sink" },
  { id: "document-write", re: /document\.write\s*\(/g, owasp: "A03", severity: "Medium", note: "DOM XSS sink" },
  { id: "raw-sql-concat", re: /(?:query|execute)\s*\(\s*[`'"].*(?:\+|\$\{).*[`'"]/gi, owasp: "A03", severity: "High", note: "Possible SQL injection" },
  { id: "child-process", re: /child_process\.(?:exec|execSync|spawn)\s*\(/g, owasp: "A03", severity: "High", note: "Command injection risk" },
  { id: "pickle-loads", re: /pickle\.loads\s*\(/g, owasp: "A08", severity: "Critical", note: "Unsafe deserialization" },
  { id: "yaml-unsafe", re: /yaml\.load\s*\([^)]*\)/g, owasp: "A08", severity: "High", note: "Use safe_load" },
  { id: "php-unserialize", re: /unserialize\s*\(\s*\$/g, owasp: "A08", severity: "High", note: "Unsafe deserialization" },
  { id: "csrf-disabled", re: /csrf(?:Protection)?\s*[:=]\s*false/gi, owasp: "A01", severity: "High", note: "CSRF protection disabled" },
  { id: "cors-wildcard-credentials", re: /Access-Control-Allow-Origin['"]\s*,\s*['"]\*['"].*credentials\s*:\s*true/gi, owasp: "A05", severity: "High", note: "Dangerous CORS combo" },
  { id: "ssl-verify-off", re: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0/gi, owasp: "A02", severity: "High", note: "TLS verification disabled" },
];

function walk(dir, files = []) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return files;
  }
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name)) walk(p, files);
    } else {
      const ext = extname(e.name).toLowerCase();
      const base = e.name.toLowerCase();
      if (TEXT_EXT.has(ext) || base.startsWith(".env") || base === "dockerfile") {
        try {
          if (statSync(p).size <= MAX_FILE_BYTES) files.push(p);
        } catch { /* skip */ }
      }
    }
  }
  return files;
}

function scanPatterns(content, patterns, file) {
  const hits = [];
  for (const pat of patterns) {
    pat.re.lastIndex = 0;
    let m;
    while ((m = pat.re.exec(content)) !== null) {
      const line = content.slice(0, m.index).split("\n").length;
      hits.push({
        type: pat.id,
        file: relative(root, file).replace(/\\/g, "/"),
        line,
        owasp: pat.owasp,
        severity: pat.severity,
        note: pat.note || "Secret or credential pattern matched — verify and rotate if real",
        evidence: m[0].slice(0, 80),
      });
    }
  }
  return hits;
}

function readManifests() {
  const manifests = [];
  const checks = [
    { path: "package.json", type: "npm", cmd: "npm audit" },
    { path: "package-lock.json", type: "npm-lock", cmd: "npm audit" },
    { path: "composer.json", type: "composer", cmd: "composer audit" },
    { path: "requirements.txt", type: "pip", cmd: "pip-audit -r requirements.txt" },
    { path: "Pipfile", type: "pipenv", cmd: "pip-audit" },
    { path: "pyproject.toml", type: "python", cmd: "pip-audit" },
    { path: "pom.xml", type: "maven", cmd: "mvn org.owasp:dependency-check-maven:check" },
    { path: "Gemfile", type: "ruby", cmd: "bundle audit" },
    { path: "go.mod", type: "go", cmd: "govulncheck ./..." },
  ];
  for (const c of checks) {
    const full = join(root, c.path);
    if (existsSync(full)) {
      manifests.push({ ...c, found: true });
    }
  }
  // csproj glob
  try {
    for (const f of readdirSync(root)) {
      if (f.endsWith(".csproj")) {
        manifests.push({ path: f, type: "dotnet", cmd: "dotnet list package --vulnerable", found: true });
      }
    }
  } catch { /* skip */ }
  return manifests;
}

function detectStack(manifests) {
  const stacks = [];
  if (manifests.some((m) => m.type === "npm" || m.type === "npm-lock")) {
    stacks.push("nextjs-node");
    try {
      const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
      if (pkg.dependencies?.next || pkg.devDependencies?.next) stacks.push("nextjs-node");
      if (pkg.dependencies?.["react-native"] || pkg.dependencies?.expo) stacks.push("mobile-rn-flutter");
    } catch { /* skip */ }
  }
  if (manifests.some((m) => m.type === "composer")) stacks.push("php-laravel-wordpress");
  if (manifests.some((m) => m.type.startsWith("pip") || m.type === "python")) stacks.push("python-django-flask");
  if (manifests.some((m) => m.type === "maven")) stacks.push("java-spring");
  if (manifests.some((m) => m.type === "dotnet")) stacks.push("dotnet-aspnet");
  if (manifests.some((m) => m.type === "go")) stacks.push("generic");
  return [...new Set(stacks.length ? stacks : ["generic"])];
}

const files = walk(root);
const secretFindings = [];
const riskyFindings = [];

for (const file of files) {
  let content;
  try {
    content = readFileSync(file, "utf8");
  } catch {
    continue;
  }
  secretFindings.push(...scanPatterns(content, SECRET_PATTERNS, file));
  riskyFindings.push(...scanPatterns(content, RISKY_API_PATTERNS, file));
}

const manifests = readManifests();
const stacks = detectStack(manifests);

const report = {
  scanner: "fable-securityaudit/scan.mjs",
  scannedAt: new Date().toISOString(),
  root,
  filesScanned: files.length,
  detectedStacks: stacks,
  dependencyManifests: manifests,
  recommendedScans: [...new Set(manifests.map((m) => m.cmd))],
  findings: [...secretFindings, ...riskyFindings],
  summary: {
    total: secretFindings.length + riskyFindings.length,
    secrets: secretFindings.length,
    riskyApis: riskyFindings.length,
    bySeverity: {},
  },
  nextSteps: [
    "Run ecosystem auditors listed in recommendedScans",
    "Complete Phase 3 manual review: references/classes/ A01–A10",
    "If APIs exist: references/owasp/api-top10-2023.md",
    "If app runs: Phase 4 WSTG dynamic tests",
    "Produce SECURITY-AUDIT.md via references/report-template.md",
  ],
};

for (const f of report.findings) {
  report.summary.bySeverity[f.severity] = (report.summary.bySeverity[f.severity] || 0) + 1;
}

const outPath = join(root, "SECURITY-AUDIT-FINDINGS.json");
try {
  writeFileSync(outPath, JSON.stringify(report, null, 2));
} catch {
  // read-only root — stdout only
}

console.log(JSON.stringify(report, null, 2));
