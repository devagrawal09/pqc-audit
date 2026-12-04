// node eval/score-all.mjs <stage> [--keys <dir>] [--heldout]
//
// Scores one stage's runs (.work/runs/<stage>/<name>/run1.jsonl) against the answer keys copied into
// .work/keys (hand-made answer keys, frozen before scoring, never edited; not published).
// Writes results/<stage>/score.<key>.json (labels, outcomes and verdicts; no key text) and
// results/<stage>/scores.md, plus the negative repositories' false-finding counts and the Factory-AI
// validators' result on each run's factory output.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, "..");
const stage = process.argv[2];
const heldout = process.argv.includes("--heldout");
const require = createRequire(import.meta.url);
const up = join(repo, "vendor/upstream-6f636d23/skills/migrate-post-quantum");
const { validateFindings } = require(join(up, "validate-findings.cjs"));
const { validateLedger } = require(join(up, "validate-coverage-ledger.cjs"));
const runsDir = join(repo, ".work/runs", stage);
const outDir = join(repo, "results", stage);
mkdirSync(outDir, { recursive: true });
const keys = [
  ["private-app", "dev/private-app.A", "private-app.A"],
  ["private-app", "dev/private-app.B", "private-app.B"],
  ["codemod", "dev/codemod", "codemod"],
  ["sigstore-js", "dev/sigstore-js", "sigstore-js"],
  ["python-tuf", "dev/python-tuf", "python-tuf"],
  ["cargo-binstall", "dev/cargo-binstall", "cargo-binstall"],
  ...(heldout ? [["fastapi-template", "heldout/fastapi-template", null], ["hackathon-starter", "heldout/hackathon-starter", null], ["gws-cli", "heldout/gws-cli", null]] : []),
];
const rows = [];
for (const [target, key, adj] of keys) {
  const run = join(runsDir, target, "run1.jsonl");
  if (!existsSync(run)) continue;
  const keyFile = join(repo, ".work/keys", `${key}.json`);
  const name = key.split("/")[1];
  const args = [join(here, "score.mjs"), "--key", keyFile, "--run", run, "--out", join(outDir, `score.${name}.json`)];
  const adjFile = adj ? join(repo, ".work/keys/adjudication", `${adj}.json`) : null;
  execFileSync("node", args, { encoding: "utf8" });
  const raw = JSON.parse(readFileSync(join(outDir, `score.${name}.json`), "utf8"));
  let adjudicated = null;
  if (adjFile && existsSync(adjFile)) {
    execFileSync("node", [...args.slice(0, 5), "--adjudication", adjFile, "--out", join(outDir, `score.${name}.adjudicated.json`)], { encoding: "utf8" });
    adjudicated = JSON.parse(readFileSync(join(outDir, `score.${name}.adjudicated.json`), "utf8")).adjudicated;
  }
  for (const f of [join(outDir, `score.${name}.json`), join(outDir, `score.${name}.adjudicated.json`)]) {
    if (!existsSync(f)) continue;
    const s = JSON.parse(readFileSync(f, "utf8"));
    for (const r of s.rows) delete r.mentions;
    writeFileSync(f, `${JSON.stringify(s, null, 2)}\n`);
  }
  rows.push({ key: name, set: key.split("/")[0], raw: raw.raw, adjudicated, mentionRecall: raw.mentionRecall, listings: raw.listings });
}
const neg = [];
for (const target of ["neg-crypto-js", "neg-MACs", "neg-cookie-parser"]) {
  const run = join(runsDir, target, "run1.jsonl");
  if (!existsSync(run)) continue;
  const o = readFileSync(run, "utf8").trim().split("\n").map((l) => JSON.parse(l)).find((e) => e.event === "run_finished")?.output ?? null;
  if (!o) {
    neg.push({ target, error: "run failed" });
    continue;
  }
  neg.push({ target, findings: o.findings.filter((f) => f.verdict !== "rejected").length, rejected: o.findings.filter((f) => f.verdict === "rejected").length, lookalikes: o.lookalikes.length, textMatches: o.textMatches.length, findingsAt: o.findings.filter((f) => f.verdict !== "rejected").map((f) => `${f.file}:${f.line} ${f.api}`) });
}
const validation = [];
for (const target of execFileSync("ls", [runsDir], { encoding: "utf8" }).trim().split("\n").filter(Boolean)) {
  const run = join(runsDir, target, "run1.jsonl");
  if (!existsSync(run)) continue;
  const d = readFileSync(run, "utf8").trim().split("\n").map((l) => JSON.parse(l)).find((e) => e.event === "run_finished");
  const fx = d?.output?.factory;
  if (!fx) {
    validation.push({ target, findings: "no factory output", ledger: "-" });
    continue;
  }
  const fe = validateFindings(fx.findings, "findings", { checkRelated: true });
  const le = validateLedger(fx.ledger, fx.findings, { requireAllAreas: true });
  validation.push({ target, records: fx.findings.length, findings: fe.length ? `INVALID (${fe.length}): ${fe.slice(0, 2).join("; ")}` : "valid", ledger: le.length ? `INVALID (${le.length}): ${le.slice(0, 2).join("; ")}` : "valid" });
}
const pct = (x) => (x === null || x === undefined ? "–" : `${x}%`);
const L = [`# Scores: ${stage}`, "", "| key | set | positives | found | recall | listed only | missed | precision | false findings | open extras | shipped-code recall | verdicts right | over-claims |", "|---|---|---|---|---|---|---|---|---|---|---|---|---|"];
for (const r of rows) {
  const n = r.raw;
  L.push(`| ${r.key} | ${r.set} | ${n.positives} | ${n.found} | ${pct(n.recallPct)} | ${n.listedOnly} | ${n.missed} | ${pct(n.precisionPct)} | ${n.falseFindings} | ${n.unadjudicatedExtras} | ${pct(n.shippedCode.recallPct)} (${n.shippedCode.found}/${n.shippedCode.total}) | ${n.verdict.ok}/${n.verdict.scored} | ${n.verdict.overClaims} |`);
}
L.push("", "Adjudicated (rulings on disagreements, written by the key maintainers and applied to the same items; dev keys only):", "", "| key | recall | precision | false findings |", "|---|---|---|---|");
for (const r of rows.filter((x) => x.adjudicated)) L.push(`| ${r.key} | ${pct(r.adjudicated.recallPct)} (${r.adjudicated.found}/${r.adjudicated.positives}) | ${pct(r.adjudicated.precisionPct)} | ${r.adjudicated.falseFindings} |`);
L.push("", "Line-level pointer (found, listed or rejected at the line) and file-level pointer:", "");
for (const r of rows) L.push(`- ${r.key}: ${r.mentionRecall.pct}% of positives pointed at, ${r.mentionRecall.filePct}% in a file pointed at`);
L.push("", "## Negative repositories", "", "| repository | findings | rejected | lookalikes | text matches |", "|---|---|---|---|---|");
for (const n of neg) L.push(`| ${n.target} | ${n.findings ?? n.error} | ${n.rejected ?? "-"} | ${n.lookalikes ?? "-"} | ${n.textMatches ?? "-"} |`);
for (const n of neg.filter((x) => x.findingsAt?.length)) L.push(`- ${n.target}: ${n.findingsAt.join(", ")}`);
L.push("", "## Factory-AI validators (pinned 6f636d23) on each run's factory output", "", "| target | records | findings | ledger |", "|---|---|---|---|");
for (const v of validation) L.push(`| ${v.target} | ${v.records ?? "-"} | ${v.findings} | ${v.ledger} |`);
writeFileSync(join(outDir, "scores.md"), `${L.join("\n")}\n`);
writeFileSync(join(outDir, "scores.json"), `${JSON.stringify({ stage, rows: rows.map(({ key, set, raw, adjudicated, mentionRecall, listings }) => ({ key, set, raw, adjudicated, mentionRecall, listings })), negatives: neg, validation }, null, 2)}\n`);
console.log(L.join("\n"));
