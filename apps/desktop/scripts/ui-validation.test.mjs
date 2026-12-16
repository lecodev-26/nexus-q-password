import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";

const read = (path) => readFile(resolve(process.cwd(), path), "utf8");
const localeCodes = ["en", "es", "ca"];
const dictionaries = Object.fromEntries(await Promise.all(localeCodes.map(async (code) => [
  code,
  JSON.parse(await read(`src/lib/i18n/${code}.json`)),
])));
const app = await read("src/App.svelte");
const css = await read("src/app.css");
const localeManifest = JSON.parse(await read("src/lib/i18n/locales.json"));

test("the supported locale manifest is exactly English, Spanish, and Catalan", () => {
  assert.deepEqual(Object.keys(localeManifest).sort(), [...localeCodes].sort());
});

test("all locale dictionaries contain the same non-empty keys", () => {
  const expected = Object.keys(dictionaries.en).sort();
  for (const code of localeCodes) {
    const dictionary = dictionaries[code];
    assert.deepEqual(Object.keys(dictionary).sort(), expected, `${code} key parity`);
    for (const [key, value] of Object.entries(dictionary)) {
      assert.equal(typeof value, "string", `${code}.${key} must be a string`);
      assert.ok(value.trim().length > 0, `${code}.${key} must not be empty`);
    }
  }
});

test("translated placeholders are preserved across all locales", () => {
  const tokens = (value) => [...value.matchAll(/\{[a-zA-Z][a-zA-Z0-9_]*\}/g)].map((match) => match[0]).sort();
  for (const key of Object.keys(dictionaries.en)) {
    for (const code of ["es", "ca"]) {
      assert.deepEqual(tokens(dictionaries[code][key]), tokens(dictionaries.en[key]), `${code}.${key} placeholders`);
    }
  }
});

test("every literal translation key used by the Svelte UI exists in every locale", () => {
  const keys = [...app.matchAll(/\bt\("((?:[^"\\]|\\.)*)"\)/g)].map((match) => match[1]);
  assert.ok(keys.length > 0, "expected translated UI strings");
  for (const key of keys) {
    for (const code of localeCodes) assert.ok(Object.hasOwn(dictionaries[code], key), `missing ${code}.${key}`);
  }
  for (const key of ["Overview", "Passwords", "Generator", "Backups", "Settings"]) {
    for (const code of localeCodes) assert.ok(Object.hasOwn(dictionaries[code], key), `missing dynamic navigation label ${code}.${key}`);
  }
});

test("locale changes update the document language and persist the preference", () => {
  assert.match(app, /document\.documentElement\.lang\s*=\s*value/);
  assert.match(app, /localStorage\.setItem\("nexus-q-password-language",\s*value\)/);
  assert.match(app, /isLocale\(savedLocale\)\s*\?\s*savedLocale\s*:\s*"en"/);
});

test("keyboard navigation has a translated skip link and a focusable main landmark", () => {
  assert.match(app, /class="skip-link" href="#main-content"/);
  assert.match(app, /<main id="main-content"[^>]*tabindex="-1"/);
  assert.match(app, /href="#main-content" onclick=\{\(\) => navigate\("overview"\)\}/);
  assert.match(css, /\.skip-link:focus-visible/);
});

test("visible keyboard focus and reduced-motion preferences are respected", () => {
  assert.match(css, /:focus-visible[\s\S]*?outline:\s*2px solid var\(--focus\)/);
  assert.match(css, /prefers-reduced-motion:\s*reduce/);
});

test("navigation and changing credential visibility expose screen-reader state", () => {
  assert.match(app, /aria-label=\{t\("Main navigation"\)\}/);
  assert.match(app, /aria-current=\{page === item\.id \? "page" : undefined\}/);
  assert.match(app, /aria-controls=\{`credential-password-\$\{item\.id\}`\}/);
  assert.match(app, /aria-expanded=\{revealedCredentialIds\.includes\(item\.id\)\}/);
  assert.match(app, /aria-live="polite"/);
  assert.match(app, /<img src="\/assets\/nexus-q-mark\.png" alt=""/);
  assert.match(app, /class="feature-icon" aria-hidden="true"/);
});

test("light and dark theme text and focus tokens meet contrast thresholds", () => {
  const block = (selector) => {
    const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const matches = [...css.matchAll(new RegExp(`${escaped}\\s*\\{([^}]*)\\}`, "g"))];
    const match = matches.find((item) => item[1].includes("--page:"));
    assert.ok(match, `missing token theme block ${selector}`);
    return Object.fromEntries([...match[1].matchAll(/--([a-z-]+):\s*(#[0-9a-fA-F]{6})/g)].map((item) => [item[1], item[2]]));
  };
  const luminance = (hex) => {
    const channels = hex.slice(1).match(/.{2}/g).map((part) => parseInt(part, 16) / 255).map((value) =>
      value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4);
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
  };
  const ratio = (a, b) => {
    const values = [luminance(a), luminance(b)].sort((x, y) => y - x);
    return (values[0] + 0.05) / (values[1] + 0.05);
  };
  for (const selector of [":root", "body.dark"]) {
    const theme = block(selector);
    assert.ok(ratio(theme.text, theme.page) >= 4.5, `${selector} primary text contrast`);
    assert.ok(ratio(theme.muted, theme.surface) >= 4.5, `${selector} muted text contrast`);
    assert.ok(ratio(theme.focus, theme.surface) >= 3, `${selector} focus indicator contrast`);
  }
});
