// node tools/split.mjs <run.jsonl> <out-dir>
//
// Writes the workflow's output (run_finished.output of a `--format jsonl` run) as files, outside the
// target: findings.json (our format), REPORT.md, cbom.json, and with `--param format=factory` also
// factory/findings.json and factory/coverage-ledger.json (Factory-AI/migrate-post-quantum schema).
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const [run, out] = process.argv.slice(2);
if (!run || !out) {
  console.error("usage: node tools/split.mjs <run.jsonl> <out-dir>");
  process.exit(2);
}
const events = readFileSync(run, "utf8").trim().split("\n").map((l) => JSON.parse(l));
const done = events.find((e) => e.event === "run_finished");
if (done?.status !== "succeeded") {
  console.error(`run did not succeed: ${done?.error ?? "no run_finished event"}`);
  process.exit(1);
}
const o = done.output;
const json = (v) => `${JSON.stringify(v, null, 2)}\n`;
mkdirSync(out, { recursive: true });
const { report, cbom, factory, ...findings } = o;
writeFileSync(join(out, "findings.json"), json(findings));
writeFileSync(join(out, "REPORT.md"), report);
writeFileSync(join(out, "cbom.json"), json(cbom));
if (factory) {
  mkdirSync(join(out, "factory"), { recursive: true });
  writeFileSync(join(out, "factory/findings.json"), json(factory.findings));
  writeFileSync(join(out, "factory/coverage-ledger.json"), json(factory.ledger));
}
console.log(`${o.summary.findings.confirmed} confirmed, ${o.summary.findings.needs_validation} needs validation, ${o.summary.findings.rejected} rejected → ${out}`);
