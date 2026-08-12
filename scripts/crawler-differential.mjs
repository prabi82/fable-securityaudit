#!/usr/bin/env node
/**
 * Crawler differential check — compare Googlebot vs browser User-Agent responses.
 * Usage: node scripts/crawler-differential.mjs <url> [additionalUrl...]
 *
 * Flags possible SEO cloaking / bot-specific content when titles, bodies, or
 * status codes diverge materially between crawler and browser personas.
 */

import { createHash } from "node:crypto";
import { writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

const urls = process.argv.slice(2);
if (urls.length === 0) {
  console.error("Usage: node scripts/crawler-differential.mjs <url> [url...]");
  process.exit(1);
}

const UAS = {
  browser:
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
  googlebot: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
  googlebotSmart:
    "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
  bingbot: "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
};

const SPAM_RE =
  /klik365|pola777|slot\s*gacor|mix\s*parlay|judi\s*online|togel|casino\s*online|viagra|cialis|crypto\s*casino|sbobet|maxwin/i;

async function fetchPersona(url, name, ua) {
  const started = Date.now();
  try {
    const res = await fetch(url, {
      redirect: "follow",
      headers: {
        "User-Agent": ua,
        Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
      },
      signal: AbortSignal.timeout(45000),
    });
    const buf = Buffer.from(await res.arrayBuffer());
    const text = buf.toString("utf8");
    const title = (text.match(/<title[^>]*>([^<]*)<\/title>/i) || [, ""])[1].trim();
    const hash = createHash("sha256").update(buf).digest("hex").slice(0, 16);
    const headers = {};
    res.headers.forEach((v, k) => {
      headers[k] = v;
    });
    return {
      persona: name,
      url: res.url,
      status: res.status,
      bytes: buf.length,
      title,
      hash,
      ms: Date.now() - started,
      cfMitigated: headers["cf-mitigated"] || null,
      server: headers["server"] || null,
      poweredBy: headers["x-powered-by"] || null,
      spamHit: SPAM_RE.test(text) || SPAM_RE.test(title),
      challenge: /just a moment|cf-browser-verification|cf-challenge/i.test(text),
      sample: text.slice(0, 240).replace(/\s+/g, " "),
    };
  } catch (err) {
    return {
      persona: name,
      url,
      status: 0,
      error: String(err.message || err),
      ms: Date.now() - started,
      spamHit: false,
      challenge: false,
    };
  }
}

function analyze(results) {
  const browser = results.find((r) => r.persona === "browser");
  const bots = results.filter((r) => r.persona !== "browser");
  const findings = [];
  for (const bot of bots) {
    if (!browser || browser.error || bot.error) continue;
    if (browser.challenge && bot.challenge) {
      findings.push({
        severity: "Info",
        code: "BOTH_CHALLENGED",
        detail: `${bot.persona} and browser both received bot-management challenge — differential inconclusive from this network`,
      });
      continue;
    }
    if (bot.spamHit && !browser.spamHit) {
      findings.push({
        severity: "Critical",
        code: "BOT_SPAM_CLOAKING",
        detail: `${bot.persona} response matched spam/SEO malware patterns while browser did not`,
      });
    }
    if (!bot.challenge && !browser.challenge && bot.hash && browser.hash && bot.hash !== browser.hash) {
      const titleDiff = bot.title !== browser.title;
      findings.push({
        severity: titleDiff ? "High" : "Medium",
        code: "CONTENT_DIVERGENCE",
        detail: `${bot.persona} body hash/title diverges from browser (bot title="${bot.title}" browser title="${browser.title}")`,
      });
    }
    if (bot.status !== browser.status && !(bot.challenge || browser.challenge)) {
      findings.push({
        severity: "Medium",
        code: "STATUS_DIVERGENCE",
        detail: `${bot.persona} status ${bot.status} vs browser ${browser.status}`,
      });
    }
  }
  return findings;
}

const outDir = join(process.cwd(), "audit-artifacts");
mkdirSync(outDir, { recursive: true });

const report = { tool: "crawler-differential", generatedAt: new Date().toISOString(), urls: [] };

for (const url of urls) {
  const results = [];
  for (const [name, ua] of Object.entries(UAS)) {
    results.push(await fetchPersona(url, name, ua));
  }
  const findings = analyze(results);
  const entry = { url, results, findings };
  report.urls.push(entry);
  console.log(`\n=== ${url} ===`);
  for (const r of results) {
    console.log(
      `${r.persona.padEnd(16)} status=${r.status} bytes=${r.bytes ?? "-"} challenge=${!!r.challenge} spam=${!!r.spamHit} title=${JSON.stringify(r.title || r.error || "")}`,
    );
  }
  if (findings.length === 0) console.log("findings: none");
  else for (const f of findings) console.log(`FINDING [${f.severity}] ${f.code}: ${f.detail}`);
}

const outPath = join(outDir, `crawler-differential-${Date.now()}.json`);
writeFileSync(outPath, JSON.stringify(report, null, 2));
console.log(`\nWrote ${outPath}`);
const critical = report.urls.some((u) => u.findings.some((f) => f.severity === "Critical"));
process.exit(critical ? 2 : 0);
