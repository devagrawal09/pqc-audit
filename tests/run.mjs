// node tests/run.mjs [--workflow <workflow.ts>]
//
// Runs the workflow on each fixture in tests/fixtures (a fresh one-commit git copy under .work), twice,
// as a dry run whose output is the whole result (eval/run-one.sh), and checks:
//   - both runs succeed and give identical output; the fixture copy is untouched (git status, HEAD)
//   - the Factory-AI findings and coverage ledger pass the pinned upstream validators (6f636d23)
//   - the expectations in tests/expect.json (found / determined / family / bits / verdict, rejected,
//     no finding, text matches, key files listed by name and never opened, language coverage)
import { execFileSync } from "node:child_process";
import { copyFileSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, "..");
const argv = process.argv.slice(2);
const workflow = resolve(argv.includes("--workflow") ? argv[argv.indexOf("--workflow") + 1] : join(repo, "workflow.ts"));
const require = createRequire(import.meta.url);
const up = join(repo, "vendor/upstream-6f636d23/skills/migrate-post-quantum");
const { validateFindings } = require(join(up, "validate-findings.cjs"));
const { validateLedger } = require(join(up, "validate-coverage-ledger.cjs"));
const expectations = JSON.parse(readFileSync(join(here, "expect.json"), "utf8"));
const git = (dir, ...a) => execFileSync("git", ["-C", dir, "-c", "core.hooksPath=/dev/null", "-c", "user.name=pqc", "-c", "user.email=pqc@example.invalid", ...a], { encoding: "utf8" });
let failures = 0;
const check = (ok, what) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) failures += 1;
};
const output = (file) => {
  const d = readFileSync(file, "utf8").trim().split("\n").map((l) => JSON.parse(l)).find((e) => e.event === "run_finished");
  return d?.status === "succeeded" ? d.output : { error: d?.error ?? "no run_finished event" };
};

for (const [name, exp] of Object.entries(expectations)) {
  console.log(`\n== ${name}`);
  const dir = execFileSync(join(repo, "eval/fresh.sh"), [join(here, "fixtures", name), name], { encoding: "utf8" }).trim();
  if (exp.review) {
    copyFileSync(join(repo, exp.review), join(dir, ".pqc-review.json"));
    git(dir, "add", "-A");
    git(dir, "commit", "-qm", "review");
  }
  const head = git(dir, "rev-parse", "HEAD");
  const runs = [1, 2].map((i) => {
    const out = join(repo, ".work/tests", `${name}.${i}.jsonl`);
    try {
      execFileSync(join(repo, "eval/run-one.sh"), [workflow, dir, out, "--param", `name=${name}`], { stdio: "pipe" });
    } catch {}
    return output(out);
  });
  const o = runs[0];
  check(!o.error, `run succeeds${o.error ? `: ${String(o.error).slice(0, 200)}` : ""}`);
  if (o.error) continue;
  check(JSON.stringify(runs[0]) === JSON.stringify(runs[1]), "two runs give identical output");
  check(git(dir, "status", "--porcelain", "--ignored").trim() === "" && git(dir, "rev-parse", "HEAD") === head, "fixture untouched");
  const fe = validateFindings(o.factory.findings, "findings", { checkRelated: true });
  const le = validateLedger(o.factory.ledger, o.factory.findings, { requireAllAreas: true });
  check(!fe.length, `Factory findings valid${fe.length ? `: ${fe.slice(0, 3).join("; ")}` : ""}`);
  check(!le.length, `Factory ledger valid${le.length ? `: ${le.slice(0, 3).join("; ")}` : ""}`);
  check(o.coverage.failures.length === 0, "no scan failures");
  const live = o.findings.filter((f) => f.verdict !== "rejected");
  const at = (xs, a) => xs.find((x) => `${x.file}:${x.line}` === a);
  for (const e of exp.found ?? []) {
    const f = at(live, e.at);
    const determined = f && f.code_fixes.algorithm && f.code_fixes.key_bits && !f.kms;
    const problems = !f ? ["not found"] : [
      e.family && f.asset.family !== e.family ? `family ${f.asset.family}` : null,
      e.key_bits && f.asset.key_bits !== e.key_bits ? `bits ${f.asset.key_bits}` : null,
      e.determined !== undefined && !!determined !== e.determined ? `determined ${!!determined}` : null,
      e.verdict && f.verdict !== e.verdict ? `verdict ${f.verdict}` : null,
    ].filter(Boolean);
    check(!problems.length, `found ${e.at} ${e.family ?? ""} ${e.key_bits ?? ""}${e.determined ? " determined" : e.determined === false ? " not determined" : ""}${e.verdict ? ` ${e.verdict}` : ""}${problems.length ? ` → ${problems.join(", ")}` : ""}`);
  }
  for (const a of exp.rejected ?? []) check(o.findings.some((f) => f.verdict === "rejected" && `${f.file}:${f.line}` === a), `rejected ${a}`);
  for (const a of exp.noFinding ?? []) check(!at(live, a), `no finding at ${a}`);
  for (const file of exp.noFindingIn ?? []) check(!live.some((f) => f.file === file), `no finding in ${file}`);
  if (exp.noFindings) check(live.length === 0, `no findings (got ${live.length})`);
  for (const a of exp.textMatches ?? []) check(o.textMatches.some((t) => `${t.file}:${t.line}` === a && t.label === "text match, not verified"), `text match, not verified, at ${a}`);
  for (const file of exp.textMatchFiles ?? []) check(o.textMatches.some((t) => t.file === file && t.label === "text match, not verified"), `text match, not verified, in ${file}`);
  for (const file of exp.keyFilesNamed ?? []) check(o.keyAndSecretFiles.some((k) => k.file === file), `${file} listed by name`);
  for (const file of exp.neverOpened ?? []) check(![...o.candidates, ...o.textMatches, ...o.findings, ...o.markers].some((x) => x.file === file), `${file} never opened (no line results from it)`);
  for (const [language, coverage] of Object.entries(exp.languages ?? {})) check(o.coverage.languages.some((l) => l.language === language && l.coverage === coverage), `${language}: ${coverage}`);
  check(typeof o.report === "string" && o.report.includes("## Coverage") && o.cbom?.bomFormat === "CycloneDX", "report and CBOM present");
}
console.log(`\n${failures ? `FAIL (${failures})` : "PASS"}`);
process.exitCode = failures ? 1 : 0;
