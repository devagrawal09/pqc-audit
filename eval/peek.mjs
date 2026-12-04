// node eval/peek.mjs <run.jsonl> — one line per finding, then the listed items and lookup counts.
import { readFileSync } from "node:fs";
const ev = readFileSync(process.argv[2], "utf8").trim().split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return {}; } });
const d = ev.find((e) => e.event === "run_finished");
if (!d?.output) {
  console.log(d?.status, d?.error);
  process.exit(1);
}
const o = d.output;
console.log(JSON.stringify(o.summary));
for (const f of o.findings) console.log(f.verdict.padEnd(16), `${f.file}:${f.line}`, "|", f.api, "|", f.operation, "|", f.asset.family, f.asset.algorithm, f.asset.key_bits, f.code_fixes.algorithm ? "A" : "-", f.code_fixes.key_bits ? "B" : "-", "|", (f.reason ?? f.blockers.join(" ; ")).slice(0, 140));
for (const k of ["lookalikes", "markers", "textMatches", "unmodeledImports", "postQuantum"]) if (o[k]?.length) console.log(k, JSON.stringify(o[k].slice(0, 30)));
console.log("lookups", JSON.stringify(o.coverage.lookups));
if (o.coverage.failures.length) console.log("failures", JSON.stringify(o.coverage.failures));
if (o.coverage.semanticSkipped.length) console.log("skipped", JSON.stringify(o.coverage.semanticSkipped));
