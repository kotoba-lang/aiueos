import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";

const REPO_ROOT = resolve(import.meta.dirname, "..");
const SESSION_INDEX = resolve(REPO_ROOT, "apps/session/index.html");
const SESSION_CLIENT = resolve(REPO_ROOT, "apps/session/client.js");
const SESSION_EDN = resolve(REPO_ROOT, "apps/session/kotoba-browser.edn");
const SESSION_PAGE = resolve(REPO_ROOT, "apps/session/src/aiueos/session/page.cljk");
const SESSION_UI = resolve(REPO_ROOT, "apps/session/src/aiueos/session/ui.cljk");

const FORBIDDEN_NEEDLES = [
  ["jp", "go", "dds"].join("-"),
  ["jp", "go", "dds"].join("_"),
  ["jp", "go", "digital", "design", "system"].join("-"),
  ["dds", "lock"].join("."),
  ["dds", "css"].join("."),
  ["dads", ""].join("-"),
  ["dds", "ext", ""].join("-"),
  ["jpGo", "DigitalDesignSystem"].join(""),
];

const EXPECTED_VIEWS = [
  "desktop",
  "murakumo",
  "itonami",
  "yataverse",
  "aozora",
  "session",
  "compositor",
  "setup",
  "manage",
  "devices",
];

const LIGHT_TOKENS: Record<string, string> = {
  "--paper": "#f6f3ec",
  "--surface": "#fffdf7",
  "--ink": "#172c29",
  "--muted": "#415e57",
  "--action": "#00655b",
  "--action-hover": "#005047",
  "--on-action": "#fffdf7",
  "--focus": "#8e381e",
  "--line": "#71867e",
};

const DARK_TOKENS: Record<string, string> = {
  "--paper": "#101918",
  "--surface": "#1b2926",
  "--ink": "#f0f5ee",
  "--muted": "#b4c8bf",
  "--action": "#8ee0c5",
  "--action-hover": "#a9eedd",
  "--on-action": "#0d241d",
  "--focus": "#ffac84",
  "--line": "#899e94",
};

function hexToRgb(hex: string): [number, number, number] {
  const clean = hex.replace(/^#/, "");
  assert.match(clean, /^[0-9a-f]{6}$/i, `Expected 6-digit hex color, got ${hex}`);
  return [
    Number.parseInt(clean.slice(0, 2), 16),
    Number.parseInt(clean.slice(2, 4), 16),
    Number.parseInt(clean.slice(4, 6), 16),
  ];
}

function relativeLuminance(hex: string): number {
  const channels = hexToRgb(hex).map((v) => {
    const s = v / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
}

function contrastRatio(fg: string, bg: string): number {
  const l1 = relativeLuminance(fg);
  const l2 = relativeLuminance(bg);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

test("tracked non-md files and apps/session/README.md contain zero legacy DDS/DADS tokens", () => {
  const tracked = execFileSync("git", ["ls-files"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  })
    .split(/\r?\n/)
    .filter((f) => f.length > 0 && !f.endsWith(".md"));

  const filesToScan = [...new Set([...tracked, "apps/session/README.md"])];
  const hits: string[] = [];

  for (const rel of filesToScan) {
    const content = readFileSync(resolve(REPO_ROOT, rel), "utf8");
    for (const needle of FORBIDDEN_NEEDLES) {
      if (content.includes(needle)) {
        hits.push(`${rel}: contains forbidden token ${needle}`);
      }
    }
  }

  assert.deepEqual(hits, []);

  for (const path of [SESSION_INDEX, SESSION_PAGE, SESSION_UI]) {
    const content = readFileSync(path, "utf8");
    assert.equal(content.includes("--hig-"), false, `${path} must not use --hig-* tokens`);
    assert.equal(
      content.includes("--color-primitive-"),
      false,
      `${path} must not use --color-primitive-* tokens`,
    );
  }
});

test("kotoba-browser.edn declares awai-4144 design system and keeps kotoba-lang/browser engine", () => {
  const edn = readFileSync(SESSION_EDN, "utf8");
  assert.match(edn, /:aiueos\.ui\/design-system\s+:awai-4144\b/);
  assert.match(edn, /:aiueos\.ui\/engine\s+:kotoba-lang\/browser\b/);
});

test("apps/session/index.html ships standalone AWAI-4144 light+dark tokens, accessibility rules, and WCAG 2.2 AA contrast", () => {
  const html = readFileSync(SESSION_INDEX, "utf8");
  assert.ok(html.startsWith("<!DOCTYPE html>"), "index.html must start with <!DOCTYPE html>");
  assert.match(html, /<meta name="color-scheme" content="light dark">/);
  assert.match(html, /<meta name="aiueos-design" content="awai-4144">/);
  assert.match(html, /--radius:\s*\.875rem;/);
  assert.match(html, /min-height:\s*44px;/);
  assert.match(html, /min-width:\s*44px;/);
  assert.match(html, /:focus-visible\s*\{[^}]*outline:\s*3px solid var\(--focus\);/);
  assert.match(html, /@media\s*\(prefers-reduced-motion:\s*reduce\)/);
  assert.match(html, /@media\s*\(forced-colors:\s*active\)/);

  const darkBlockMatch = html.match(/@media\s*\(prefers-color-scheme:\s*dark\)\s*\{\s*:root\s*\{([^}]+)\}/);
  assert.ok(darkBlockMatch, "Missing @media (prefers-color-scheme: dark) :root block");
  const darkBlock = darkBlockMatch[1];
  const lightBlock = html.slice(0, darkBlockMatch.index);

  for (const [token, value] of Object.entries(LIGHT_TOKENS)) {
    const re = new RegExp(`${token}:\\s*${value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")};`);
    assert.match(lightBlock, re, `Missing light token ${token}: ${value}`);
  }
  for (const [token, value] of Object.entries(DARK_TOKENS)) {
    const re = new RegExp(`${token}:\\s*${value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")};`);
    assert.match(darkBlock, re, `Missing dark token ${token}: ${value}`);
  }

  for (const [themeName, tokens] of [
    ["light", LIGHT_TOKENS],
    ["dark", DARK_TOKENS],
  ] as const) {
    const textPairs: Array<[string, string]> = [
      ["--ink", "--paper"],
      ["--ink", "--surface"],
      ["--muted", "--paper"],
      ["--muted", "--surface"],
      ["--action", "--paper"],
      ["--action", "--surface"],
      ["--action-hover", "--paper"],
      ["--action-hover", "--surface"],
      ["--on-action", "--action"],
      ["--on-action", "--action-hover"],
      ["--focus", "--paper"],
      ["--focus", "--surface"],
    ];
    for (const [fg, bg] of textPairs) {
      const ratio = contrastRatio(tokens[fg], tokens[bg]);
      assert.ok(
        ratio >= 4.5,
        `${themeName} contrast ${fg} (${tokens[fg]}) on ${bg} (${tokens[bg]}) = ${ratio.toFixed(2)} < 4.5`,
      );
    }

    for (const bg of ["--paper", "--surface"]) {
      const ratio = contrastRatio(tokens["--line"], tokens[bg]);
      assert.ok(
        ratio >= 3.0,
        `${themeName} UI boundary contrast --line (${tokens["--line"]}) on ${bg} (${tokens[bg]}) = ${ratio.toFixed(2)} < 3.0`,
      );
    }
  }
});

test("apps/session/index.html preserves all views, client.js DOM bindings, and .ui-chip controls", () => {
  const html = readFileSync(SESSION_INDEX, "utf8");
  const clientJs = readFileSync(SESSION_CLIENT, "utf8");

  for (const view of EXPECTED_VIEWS) {
    assert.match(
      html,
      new RegExp(`<section[^>]*id="${view}"[^>]*data-view="${view}"`),
      `Missing view section for ${view}`,
    );
  }

  const getByIdMatches = [...clientJs.matchAll(/document\.getElementById\("([^"]+)"\)/g)];
  assert.ok(getByIdMatches.length > 0, "Expected client.js to query DOM ids");
  for (const match of getByIdMatches) {
    const id = match[1];
    assert.match(
      html,
      new RegExp(`\\bid="${id}"`),
      `client.js references #${id} which is missing from apps/session/index.html`,
    );
  }

  assert.ok(html.includes(clientJs.trim()), "apps/session/index.html must inline client.js verbatim");
  assert.ok(clientJs.includes('.ui-chip'), "client.js must query .ui-chip");

  for (const winId of ["wm-window-1", "wm-window-2"]) {
    const start = html.indexOf(`id="${winId}"`);
    assert.ok(start >= 0, `Missing ${winId}`);
    const end = html.indexOf("</article>", start);
    assert.ok(end > start, `Missing closing </article> for ${winId}`);
    const section = html.slice(start, end);
    assert.match(section, /class="[^"]*\bui-chip\b[^"]*"/, `Missing .ui-chip inside ${winId}`);
  }
});
