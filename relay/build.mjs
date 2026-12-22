// Builds the phone page: dist/index.html (one file, the same for every relay) and dist/_headers. No dependencies.
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const path = (relative) => fileURLToPath(new URL(relative, import.meta.url));
const text = (relative) => readFileSync(path(relative), "utf8");

function once(page, from, to) {
  if (page.split(from).length !== 2) throw new Error(`app/index.html must contain ${from} exactly once`);
  return page.replace(from, () => to); // a function, so "$&" in the code is not a pattern
}

function inline(name) {
  const code = text(name);
  // These would end or change the script element that holds the code.
  if (/<\/script|<script|<!--/i.test(code)) throw new Error(`${name} contains markup that would break the page`);
  return `<script>\n${code}</script>\n`;
}

export function build(source = text("../app/index.html")) {
  const main = '<script nonce="__NONCE__">';
  let html = once(source, main, inline("page/noise.js") + inline("page/remote.js") + "<script>");
  html = once(html, '<style nonce="__NONCE__">', "<style>");
  html = once(html, 'content="__TOKEN__"', 'content=""'); // the relay has no access key
  if (/__TOKEN__|__NONCE__/.test(html)) throw new Error("a placeholder was left in the page");
  if (html.includes("\r")) throw new Error("use LF line ends: browsers change CRLF before hashing");

  const blocks = [...html.matchAll(/<(script|style)>([\s\S]*?)<\/\1>/g)];
  if (blocks.length !== html.match(/<(script|style)\b/gi).length) throw new Error("a script or style has no hash");
  const hashes = (tag) => blocks.filter((b) => b[1] === tag)
    .map((b) => `'sha256-${createHash("sha256").update(b[2]).digest("base64")}'`).join(" ");
  // 'self' covers this page's own wss:// address in every browser that has X25519, which the page needs anyway.
  // So no host name appears here, and both files are the same for every relay.
  const csp = `default-src 'none'; script-src ${hashes("script")}; style-src ${hashes("style")}; connect-src 'self'; `
    + "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
  const headers = ["/*", `Content-Security-Policy: ${csp}`, "Referrer-Policy: no-referrer",
    "X-Content-Type-Options: nosniff", "Cache-Control: no-store"].join("\n  ") + "\n";
  return { html, headers };
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { html, headers } = build();
  mkdirSync(path("dist"), { recursive: true });
  writeFileSync(path("dist/index.html"), html);
  writeFileSync(path("dist/_headers"), headers);
}
