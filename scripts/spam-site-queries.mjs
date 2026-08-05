#!/usr/bin/env node
/**
 * Indexed-spam / site: ranking risk helper.
 * Usage: node scripts/spam-site-queries.mjs <domain>
 *
 * Emits suggested Google/Bing query URLs and runs lightweight public HTML
 * searches where reachable. Does not use unofficial Google APIs.
 */

import { writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

const domain = (process.argv[2] || "").replace(/^https?:\/\//, "").replace(/\/$/, "");
if (!domain) {
  console.error("Usage: node scripts/spam-site-queries.mjs <domain>");
  process.exit(1);
}

const SPAM_TERMS = [
  "KLIK365",
  "POLA777",
  "slot",
  "parlay",
  "gacor",
  "judi",
  "togel",
  "casino",
  "viagra",
  "poker",
  "sbobet",
  "maxwin",
];

const queries = [
  `site:${domain}`,
  `site:www.${domain.replace(/^www\./, "")}`,
  ...SPAM_TERMS.map((t) => `"${t}" site:${domain}`),
  `site:${domain} (casino OR slot OR judi OR togel OR viagra OR poker)`,
];

function searchUrl(engine, q) {
  if (engine === "google") return `https://www.google.com/search?q=${encodeURIComponent(q)}`;
  if (engine === "bing") return `https://www.bing.com/search?q=${encodeURIComponent(q)}`;
  return `https://html.duckduckgo.com/html/?q=${encodeURIComponent(q)}`;
}

async function probeDdg(q) {
  try {
    const res = await fetch("https://html.duckduckgo.com/html/", {
      method: "POST",
      headers: {
        "User-Agent": "Mozilla/5.0 (compatible; fable-securityaudit/1.0)",
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: `q=${encodeURIComponent(q)}`,
      signal: AbortSignal.timeout(25000),
      redirect: "follow",
    });
    const text = await res.text();
    const titles = [...text.matchAll(/class="result__a"[^>]*>([^<]+)</g)].map((m) => m[1]);
    const snippets = [...text.matchAll(/class="result__snippet"[^>]*>([\s\S]*?)<\/a>/g)].map((m) =>
      m[1].replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 180),
    );
    const spamHits = SPAM_TERMS.filter((t) => new RegExp(t, "i").test(text));
    return { status: res.status, titles: titles.slice(0, 8), snippets: snippets.slice(0, 5), spamHits };
  } catch (err) {
    return { error: String(err.message || err) };
  }
}

const outDir = join(process.cwd(), "audit-artifacts");
mkdirSync(outDir, { recursive: true });

const report = {
  tool: "spam-site-queries",
  domain,
  generatedAt: new Date().toISOString(),
  manualReviewUrls: {
    google: queries.slice(0, 6).map((q) => searchUrl("google", q)),
    bing: queries.slice(0, 6).map((q) => searchUrl("bing", q)),
  },
  probes: [],
};

console.log(`Domain: ${domain}`);
console.log("\nManual review (open in browser):");
for (const q of queries.slice(0, 8)) {
  console.log(`- Google: ${searchUrl("google", q)}`);
}

for (const q of [`site:${domain}`, `"POLA777" site:${domain}`, `"KLIK365" site:${domain}`, `site:${domain} slot OR casino OR judi`]) {
  process.stdout.write(`Probing DDG: ${q} ... `);
  const result = await probeDdg(q);
  report.probes.push({ query: q, ...result });
  if (result.error) console.log(`error: ${result.error}`);
  else console.log(`titles=${result.titles.length} spamHits=${(result.spamHits || []).join(",") || "none"}`);
  if (result.titles?.length) {
    for (const t of result.titles.slice(0, 3)) console.log(`  • ${t}`);
  }
}

const spamDetected = report.probes.some((p) => (p.spamHits || []).length > 0);
report.summary = {
  spamSignalsDetected: spamDetected,
  recommendation: spamDetected
    ? "Confirm in Google Search Console; request removals; hunt UA-based cloaking and residual webshells"
    : "No lightweight DDG spam signals — still verify Google site: SERP manually",
};

const outPath = join(outDir, `spam-site-queries-${domain.replace(/[^a-z0-9.-]/gi, "_")}-${Date.now()}.json`);
writeFileSync(outPath, JSON.stringify(report, null, 2));
console.log(`\nWrote ${outPath}`);
process.exit(spamDetected ? 2 : 0);
