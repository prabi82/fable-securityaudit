#!/usr/bin/env node
/**
 * Find skills in a local Anthropic-Cybersecurity-Skills clone.
 *
 * Usage:
 *   node scripts/find-anthropic-skill.mjs <anthropic-repo-path> [--tag x] [--subdomain y] [--query z]
 *
 * Example:
 *   node scripts/find-anthropic-skill.mjs ../Anthropic-Cybersecurity-Skills --query "broken access control"
 *   node scripts/find-anthropic-skill.mjs ../Anthropic-Cybersecurity-Skills --subdomain penetration-testing
 */

import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { join } from "node:path";

const args = process.argv.slice(2);
const repoPath = args.find((a) => !a.startsWith("--"));
if (!repoPath) {
  console.error("Usage: node scripts/find-anthropic-skill.mjs <anthropic-repo-path> [--tag T] [--subdomain S] [--query Q]");
  process.exit(1);
}

function getArg(name) {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : null;
}

const tag = getArg("tag")?.toLowerCase();
const subdomain = getArg("subdomain")?.toLowerCase();
const query = getArg("query")?.toLowerCase();

const skillsDir = join(repoPath.replace(/\\/g, "/"), "skills");
if (!existsSync(skillsDir)) {
  console.error(`Skills directory not found: ${skillsDir}`);
  console.error("Clone: git clone https://github.com/mukul975/Anthropic-Cybersecurity-Skills.git");
  process.exit(1);
}

function parseFrontmatter(content) {
  const m = content.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  if (!m) return {};
  const fm = {};
  for (const line of m[1].split("\n")) {
    const kv = line.match(/^(\w+):\s*(.+)$/);
    if (kv) fm[kv[1]] = kv[2].replace(/^['"]|['"]$/g, "");
    const list = line.match(/^(\w+):\s*$/);
    if (list) fm[list[1]] = [];
  }
  // tags as list
  const tagsBlock = m[1].match(/^tags:\s*\n((?:\s*-\s*.+\n?)+)/m);
  if (tagsBlock) {
    fm.tags = tagsBlock[1].match(/-\s*(.+)/g)?.map((t) => t.replace(/^-\s*/, "").trim()) || [];
  }
  return fm;
}

const results = [];
for (const dir of readdirSync(skillsDir)) {
  const skillPath = join(skillsDir, dir, "SKILL.md");
  if (!statSync(join(skillsDir, dir)).isDirectory()) continue;
  if (!existsSync(skillPath)) continue;
  let content;
  try {
    content = readFileSync(skillPath, "utf8");
  } catch {
    continue;
  }
  const fm = parseFrontmatter(content);
  const name = fm.name || dir;
  const sub = (fm.subdomain || "").toLowerCase();
  const tags = (fm.tags || []).map((t) => t.toLowerCase());
  const desc = (fm.description || content.slice(0, 500)).toLowerCase();

  if (subdomain && sub !== subdomain && !sub.includes(subdomain)) continue;
  if (tag && !tags.includes(tag) && !desc.includes(tag) && !name.includes(tag)) continue;
  if (query) {
    const hay = `${name} ${sub} ${tags.join(" ")} ${desc}`;
    if (!query.split(/\s+/).every((w) => hay.includes(w))) continue;
  }

  results.push({
    name,
    path: `skills/${dir}/SKILL.md`,
    subdomain: fm.subdomain || null,
    tags: fm.tags || [],
    description: (fm.description || "").slice(0, 160),
  });
}

results.sort((a, b) => a.name.localeCompare(b.name));
console.log(JSON.stringify({
  source: "github.com/mukul975/Anthropic-Cybersecurity-Skills",
  query: { tag, subdomain, query },
  count: results.length,
  skills: results,
}, null, 2));
