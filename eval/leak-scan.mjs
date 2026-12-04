// node eval/leak-scan.mjs <stage> — looks for key material in every output of a stage: PEM markers,
// JWT-shaped tokens, and every key-like run (40+ base64/hex characters with at least 4 digits, 4 upper- and
// 4 lower-case letters, so not a path or identifier) that also occurs in the target's own files.
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const stage = process.argv[2];
const keyLike = (s) => (s.match(/[0-9]/g) ?? []).length >= 4 && (s.match(/[A-Z]/g) ?? []).length >= 4 && (s.match(/[a-z]/g) ?? []).length >= 4;
let hits = 0;
let scanned = 0;
let literals = 0;
for (const name of readdirSync(join(repo, ".work/runs", stage))) {
  const target = join(repo, ".work/targets", name);
  const runs = readdirSync(join(repo, ".work/runs", stage, name)).filter((f) => f.endsWith(".jsonl"));
  const long = new Set();
  for (const f of execFileSync("git", ["-C", target, "ls-files"], { encoding: "utf8", maxBuffer: 1 << 28 }).trim().split("\n")) {
    if (/\.(png|jpe?g|gif|ico|woff2?|ttf|pdf|zip|gz|wasm|lock)$|lock\.json$|\.sum$/.test(f)) continue;
    let t;
    try {
      t = readFileSync(join(target, f), "utf8");
    } catch {
      continue;
    }
    for (const m of t.matchAll(/[A-Za-z0-9+/=_-]{40,}/g)) if (keyLike(m[0])) long.add(m[0]);
  }
  literals += long.size;
  for (const r of runs) {
    const text = readFileSync(join(repo, ".work/runs", stage, name, r), "utf8");
    scanned += 1;
    const found = [];
    if (/-----BEGIN [A-Z ]*(PRIVATE KEY|CERTIFICATE)-----/.test(text)) found.push("PEM marker");
    if (/eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\./.test(text)) found.push("JWT");
    for (const m of text.matchAll(/[A-Za-z0-9+/=_-]{40,}/g)) if (long.has(m[0])) found.push(`literal ${m[0].slice(0, 8)}… (${m[0].length} chars)`);
    if (found.length) {
      hits += found.length;
      console.log(`${name}/${r}: ${[...new Set(found)].slice(0, 6).join(", ")}`);
    }
  }
}
console.log(`leak scan ${stage}: ${scanned} output file(s), ${literals} long literal(s) from the targets, ${hits} hit(s)`);
process.exitCode = hits ? 1 : 0;
