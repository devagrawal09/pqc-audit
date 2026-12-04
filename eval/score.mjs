// node eval/score.mjs --key <key.json> --out <score.json> [--tol 3] [--adjudication <file.json>] ( --run <run.jsonl> | --findings <findings.json> )
//
// The scorer of an earlier evaluation harness (unchanged below the input section),
// with its --run input adapted to this workflow's output: findings (not rejected) are detections,
// "confirmable" when the code fixes algorithm and key size; rejected findings are detections with
// proposed "rejected"; candidates, text matches, lookalikes, markers, dependencies, unmodeled imports
// and key-file names are mentions (listed for a human, never findings).
import { readFileSync, writeFileSync } from "node:fs";

const argv = process.argv.slice(2);
const opt = (n) => {
  const i = argv.indexOf(`--${n}`);
  return i >= 0 ? argv[i + 1] : undefined;
};
const tol = Number(opt("tol") ?? 3);
const key = JSON.parse(readFileSync(opt("key"), "utf8"));
const adjudication = opt("adjudication") ? JSON.parse(readFileSync(opt("adjudication"), "utf8")) : { rulings: [] };

// ---- tool output → detections + mentions ------------------------------------------------
let tool = "?";
let detections = [];
let mentions = [];
let extra = {};
if (opt("run")) {
  tool = "workflow-2.0";
  const events = readFileSync(opt("run"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
  const o = events.find((e) => e.event === "run_finished").output;
  detections = o.findings.map((f) => ({
    file: f.file, line: f.line,
    proposed: f.verdict === "rejected" ? "rejected" : f.code_fixes.algorithm && f.code_fixes.key_bits && !f.kms ? "confirmable" : "needs_validation",
    family: f.asset.family, algorithm: f.asset.algorithm, key_bits: f.asset.key_bits, what: f.api, lang: f.language,
    partOf: f.part_of && !(f.part_of.file === f.file && f.part_of.line === f.line) ? `${f.part_of.file}:${f.part_of.line}` : null,
  }));
  mentions = [
    ...o.candidates.map((c) => ({ file: c.file, line: c.line, what: `candidate:${c.pattern}` })),
    ...o.textMatches.map((t) => ({ file: t.file, line: t.line, what: `text-match:${t.rule}` })),
    ...o.lookalikes.map((l) => ({ file: l.file, line: l.line, what: `lookalike:${l.callee}` })),
    ...o.markers.map((m) => ({ file: m.file, line: m.line, what: `marker:${m.value}` })),
    ...o.dependencies.map((d) => ({ file: d.file, line: d.line, what: `dependency:${d.library}` })),
    ...o.unmodeledImports.map((u) => ({ file: u.file, line: u.line, what: `unmodeled-import:${u.what}` })),
    ...o.postQuantum.map((u) => ({ file: u.file, line: u.line, what: "post-quantum" })),
    ...o.keyAndSecretFiles.map((k) => ({ file: k.file, line: 1, what: "key-or-secret-file" })),
  ];
  extra = { notCovered: o.coverage.languages.filter((l) => l.coverage !== "semantic").map((l) => `${l.language} (${l.coverage}): ${l.files} files`) };
} else if (opt("findings")) {
  tool = opt("tool") ?? "findings";
  const fs = JSON.parse(readFileSync(opt("findings"), "utf8"));
  const proposed = (f) => (f.verdict === "rejected" ? "rejected" : f.verdict === "confirmed" ? "confirmable" : "needs_validation");
  for (const f of fs) {
    const [first, ...rest] = (f.evidence ?? []).filter((e) => typeof e.line === "number");
    if (!first) continue;
    detections.push({ file: first.ref, line: first.line, proposed: proposed(f), family: f.asset?.family ?? "unknown", algorithm: f.asset?.algorithm ?? null, key_bits: f.asset?.key_bits ?? null, what: f.title ?? f.fingerprint, lang: "?" });
    // Further evidence lines of a record are places the auditor pointed at.
    for (const e of rest) mentions.push({ file: e.ref, line: e.line, what: `evidence of ${f.fingerprint}` });
  }
} else if (opt("upstream-scan")) {
  tool = "upstream scan-crypto.cjs";
  const scan = JSON.parse(readFileSync(opt("upstream-scan"), "utf8"));
  mentions = scan.candidates.map((c) => ({ file: c.file, line: c.line, what: `candidate:${c.pattern}${c.library ? `:${c.library}` : ""}` }));
  extra = { filesScanned: scan.summary?.files_scanned ?? scan.files_scanned ?? null, suppressed: scan.summary?.suppressed ?? null };
} else {
  throw new Error("give --run, --findings or --upstream-scan");
}

// ---- matching --------------------------------------------------------------------------
const near = (k, d) => k.file === d.file && (Math.abs(k.line - d.line) <= tol || (k.end_line && d.line >= k.line && d.line <= k.end_line + 1));
const dist = (k, d) => Math.abs(k.line - d.line);
const entries = key.entries;
const order = { positive: 0, negative: 1, "protocol-marker": 2, dependency: 3, config: 4 };
const pairs = [];
entries.forEach((k, ki) => detections.forEach((d, di) => near(k, d) && pairs.push({ ki, di, d: dist(k, d) + (order[k.kind] ?? 9) * 0.01 })));
pairs.sort((a, b) => a.d - b.d);
const kDet = new Map();
const dKey = new Map();
for (const p of pairs) {
  if (kDet.has(p.ki) || dKey.has(p.di)) continue;
  kDet.set(p.ki, p.di);
  dKey.set(p.di, p.ki);
}
const mentionNear = (k) => mentions.filter((m) => near(k, m));

const FAM = (f) => {
  const x = (f ?? "unknown").toLowerCase().replace(/[^a-z0-9]/g, "");
  return x === "x25519" || x === "x448" ? "ecdh" : x;
};
const famEq = (kf, df) => FAM(kf) === FAM(df);
const codeDetermined = (k) => ["code", "guard"].includes(k.determined_by) && !["unknown", "multiple", "none"].includes(FAM(k.family));
// Scoring rule: a code-determined algorithm whose name fixes the size (Ed25519, X25519, a named
// curve, ES256…) is "confirmable" even when the labeler left key_bits empty; RSA, DSA and DH need
// a size in the key entry.
const SIZE_IN_NAME = /ed25519|ed448|x25519|x448|p-?(256|384|521)|secp(256|384|521)|prime256|es(256|384|512)|nistp/i;
const expectedVerdict = (k) => (codeDetermined(k) && (typeof k.key_bits === "number" || SIZE_IN_NAME.test(String(k.algorithm))) ? "confirmable" : "needs_validation");

const rows = [];
entries.forEach((k, ki) => {
  const d = kDet.has(ki) ? detections[kDet.get(ki)] : null;
  const m = mentionNear(k);
  const row = { id: k.id, kind: k.kind, at: `${k.file}:${k.line}`, scope: k.scope, operation: k.operation, keyFamily: k.family, keyAlgorithm: k.algorithm, keyBits: k.key_bits, determined_by: k.determined_by, confidence: k.confidence };
  if (k.kind === "positive") {
    if (d && d.proposed !== "rejected") {
      row.outcome = "found";
      row.tool = { at: `${d.file}:${d.line}`, proposed: d.proposed, family: d.family, algorithm: d.algorithm, key_bits: d.key_bits, what: d.what, how: d.how };
      row.expectedVerdict = expectedVerdict(k);
      row.verdictOk = d.proposed === row.expectedVerdict;
      row.familyKnownInKey = codeDetermined(k);
      row.familyOk = codeDetermined(k) ? famEq(k.family, d.family) : FAM(d.family) === "unknown" || famEq(k.family, d.family) ? true : "tool names a family the key says code does not fix";
      row.wrongFamily = FAM(d.family) !== "unknown" && !["unknown", "multiple"].includes(FAM(k.family)) && !famEq(k.family, d.family);
    } else if (d) {
      row.outcome = "wrongly-rejected";
      row.tool = { at: `${d.file}:${d.line}`, proposed: d.proposed, what: d.what };
    } else if (m.length) {
      row.outcome = "listed-only";
      row.mentions = [...new Set(m.map((x) => x.what))].slice(0, 6);
    } else row.outcome = "missed";
  } else if (k.kind === "negative") {
    if (d && d.proposed !== "rejected") {
      row.outcome = "false-finding";
      row.tool = { at: `${d.file}:${d.line}`, proposed: d.proposed, family: d.family, what: d.what };
    } else if (d) row.outcome = "correctly-rejected";
    else row.outcome = m.length ? "not-a-finding (listed as a candidate)" : "not-a-finding";
    if (m.length) row.mentions = [...new Set(m.map((x) => x.what))].slice(0, 6);
  } else {
    // dependency / protocol-marker / config: a listing is what is expected of a tool here
    row.outcome = d ? "found-as-detection" : m.length ? "listed" : "not-listed";
    if (d) row.tool = { at: `${d.file}:${d.line}`, proposed: d.proposed, what: d.what };
    if (m.length) row.mentions = [...new Set(m.map((x) => x.what))].slice(0, 6);
  }
  rows.push(row);
});
const extras = detections
  .map((d, di) => ({ d, di }))
  .filter(({ di }) => !dKey.has(di))
  .map(({ d }) => ({ at: `${d.file}:${d.line}`, proposed: d.proposed, family: d.family, algorithm: d.algorithm, what: d.what, lang: d.lang, partOf: d.partOf ?? null }));
// A method call on a value made by a matched crypto call (`ecdh.computeSecret()`) restates that
// call's asset: it is neither a new true positive nor a false finding.
const globRe = (g) => new RegExp("^" + g.trim().replace(/[.+^$()|[\]{}\\]/g, "\\$&").replace(/\*\*\//g, "(.*/)?").replace(/\*\*/g, ".*").replace(/\*/g, "[^/]*") + "$");
const sampled = (key.not_reviewed ?? []).flatMap((n) => String(n.path_or_glob ?? "").split(/,\s*/)).map((g) => g.replace(/\s*\(.*$/, "")).filter(Boolean).map((g) => ({ g, re: globRe(g) }));
for (const e of extras) e.inSampledFile = sampled.some((x) => x.re.test(e.at.replace(/:\d+$/, "")) || e.at.startsWith(x.g.replace(/\*.*$/, "")) && x.g.includes("*") === false && e.at.replace(/:\d+$/, "") === x.g);
const matchedAt = new Set([...dKey.keys()].map((di) => `${detections[di].file}:${detections[di].line}`));
for (const e of extras) e.partOfMatched = !!(e.partOf && matchedAt.has(e.partOf));
const filesPointedAt = new Set([...detections, ...mentions].map((x) => x.file));

// ---- adjudication -------------------------------------------------------------------
// rulings: [{ item: "K012" | "<file>:<line>", ruling: "workflow-wrong" | "key-wrong" | "baseline-wrong" | "unknown", effect?, reason }]
// effect (what the ruling changes in the adjudicated numbers):
//   "extra-is-real"      an unmatched detection is a real public-key use the key missed  → true positive
//   "extra-is-false"     an unmatched detection is not a public-key use                  → false finding
//   "extra-is-duplicate" an unmatched detection restates a key entry already matched      → not counted
//   "key-not-positive"   a key positive is not a public-key use after all                → removed from recall
//   "key-is-positive"    a key negative is a public-key use after all                    → counted as positive
//   "verdict-ok"/"verdict-wrong"  overrules the expected verdict for a found positive
const ruleFor = (id) => adjudication.rulings.filter((r) => r.item === id && (!r.tool || r.tool === tool || (Array.isArray(r.tool) && r.tool.includes(tool))));
for (const r of rows) r.rulings = ruleFor(r.id).concat(ruleFor(r.at)).map(({ ruling, effect, reason }) => ({ ruling, effect, reason }));
for (const e of extras) e.rulings = ruleFor(e.at).map(({ ruling, effect, reason }) => ({ ruling, effect, reason }));
const has = (x, effect) => x.rulings.some((r) => r.effect === effect);

// ---- numbers --------------------------------------------------------------------------
const pct = (a, b) => (b ? Math.round((1000 * a) / b) / 10 : null);
function numbers(adjudicated) {
  const positives = rows.filter((r) => (r.kind === "positive" && !(adjudicated && has(r, "key-not-positive"))) || (adjudicated && r.kind === "negative" && has(r, "key-is-positive")));
  const isFound = (r) => r.outcome === "found" || (r.kind === "negative" && r.outcome === "false-finding");
  const found = positives.filter(isFound);
  const group = (rs) => ({ total: rs.length, found: rs.filter(isFound).length, listedOnly: rs.filter((r) => r.outcome === "listed-only" || /listed as a candidate/.test(r.outcome)).length, wronglyRejected: rs.filter((r) => r.outcome === "wrongly-rejected" || r.outcome === "correctly-rejected").length, missed: rs.filter((r) => r.outcome === "missed" || r.outcome === "not-a-finding").length });
  const all = group(positives);
  const shipped = group(positives.filter((r) => ["app", "library"].includes(r.scope)));
  const negatives = rows.filter((r) => r.kind === "negative" && !(adjudicated && has(r, "key-is-positive")));
  const falseOnNegatives = negatives.filter((r) => r.outcome === "false-finding").length + (adjudicated ? rows.filter((r) => r.kind === "positive" && has(r, "key-not-positive") && r.outcome === "found").length : 0);
  const liveExtras = extras.filter((e) => e.proposed !== "rejected" && !e.partOfMatched && !e.inSampledFile);
  const extraReal = adjudicated ? liveExtras.filter((e) => has(e, "extra-is-real")).length : 0;
  const extraFalse = adjudicated ? liveExtras.filter((e) => has(e, "extra-is-false")).length : 0;
  const extraDup = adjudicated ? liveExtras.filter((e) => has(e, "extra-is-duplicate")).length : 0;
  const extraOpen = liveExtras.length - extraReal - extraFalse - extraDup;
  const tp = found.length + extraReal;
  const fp = falseOnNegatives + extraFalse + (adjudicated ? 0 : 0);
  const verdictRows = found.filter((r) => r.kind === "positive");
  const vOk = verdictRows.filter((r) => (adjudicated && has(r, "verdict-ok")) || (r.verdictOk && !(adjudicated && has(r, "verdict-wrong")))).length;
  const famRows = verdictRows.filter((r) => r.familyKnownInKey);
  return {
    positives: all.total + extraReal,
    found: tp,
    recallPct: pct(tp, all.total + extraReal),
    listedOnly: all.listedOnly,
    foundOrListedPct: pct(tp + all.listedOnly, all.total + extraReal),
    wronglyRejected: all.wronglyRejected,
    missed: all.missed,
    shippedCode: { ...shipped, recallPct: pct(shipped.found, shipped.total), foundOrListedPct: pct(shipped.found + shipped.listedOnly, shipped.total) },
    detectionsNotRejected: detections.filter((d) => d.proposed !== "rejected").length,
    falseFindings: fp,
    unadjudicatedExtras: extraOpen,
    precisionPct: pct(tp, tp + fp + extraOpen),
    precisionIfOpenExtrasAreRealPct: pct(tp + extraOpen, tp + fp + extraOpen),
    verdict: {
      scored: verdictRows.length,
      ok: vOk,
      accuracyPct: pct(vOk, verdictRows.length),
      // over-claim: the tool says code-determined where the key says it is not. under-claim: the reverse.
      overClaims: verdictRows.filter((r) => !r.verdictOk && r.tool.proposed === "confirmable" && !(adjudicated && has(r, "verdict-ok"))).length,
      underClaims: verdictRows.filter((r) => !r.verdictOk && r.tool.proposed !== "confirmable" && !(adjudicated && has(r, "verdict-ok"))).length,
    },
    family: { scored: famRows.length, ok: famRows.filter((r) => r.familyOk === true).length, accuracyPct: pct(famRows.filter((r) => r.familyOk === true).length, famRows.length), wrongFamily: verdictRows.filter((r) => r.wrongFamily).length },
    negatives: { total: negatives.length, falseFinding: negatives.filter((r) => r.outcome === "false-finding").length, correctlyRejected: negatives.filter((r) => r.outcome === "correctly-rejected").length, listedAsCandidate: negatives.filter((r) => /listed as a candidate/.test(r.outcome)).length },
    rejectedDetections: detections.filter((d) => d.proposed === "rejected").length,
    extrasInFilesTheLabelerSampled: extras.filter((e) => e.proposed !== "rejected" && e.inSampledFile).length,
    extrasPartOfAMatchedUse: extras.filter((e) => e.proposed !== "rejected" && e.partOfMatched).length,
  };
}
const listing = (kind) => {
  const rs = rows.filter((r) => r.kind === kind);
  return { total: rs.length, listed: rs.filter((r) => r.outcome !== "not-listed").length };
};
const byOp = {};
for (const r of rows.filter((x) => x.kind === "positive")) {
  const o = (byOp[r.operation] ??= { total: 0, found: 0, listedOnly: 0, missed: 0 });
  o.total += 1;
  if (r.outcome === "found") o.found += 1;
  else if (r.outcome === "listed-only") o.listedOnly += 1;
  else o.missed += 1;
}
const result = {
  tool,
  target: key.target,
  commit: key.commit,
  labeler: key.labeler,
  tolLines: tol,
  detections: detections.length,
  mentions: mentions.length,
  extra,
  raw: numbers(false),
  adjudicated: adjudication.rulings.length ? numbers(true) : null,
  listings: { dependency: listing("dependency"), "protocol-marker": listing("protocol-marker"), config: listing("config") },
  byOperation: byOp,
  // candidate-level view: is every positive at least a place the tool points at?
  mentionRecall: (() => {
    const pos = rows.filter((r) => r.kind === "positive");
    const hit = pos.filter((r) => r.outcome === "found" || r.outcome === "listed-only" || r.outcome === "wrongly-rejected");
    const fileHit = pos.filter((r) => filesPointedAt.has(r.at.replace(/:\d+$/, "")));
    return { positives: pos.length, pointedAt: hit.length, pct: pct(hit.length, pos.length), filePointedAt: fileHit.length, filePct: pct(fileHit.length, pos.length), mentionsTotal: mentions.length, filesPointedAt: filesPointedAt.size };
  })(),
  rows,
  extras,
};
if (opt("out")) writeFileSync(opt("out"), `${JSON.stringify(result, null, 2)}\n`);
const n = result.adjudicated ?? result.raw;
console.log(
  `${tool} on ${key.target}: positives ${n.positives}, found ${n.found} (recall ${n.recallPct}%), listed-only ${n.listedOnly}, missed ${n.missed}, wrongly rejected ${n.wronglyRejected}; ` +
    `shipped-code recall ${n.shippedCode.recallPct}% (${n.shippedCode.found}/${n.shippedCode.total}); false findings ${n.falseFindings}, open extras ${n.unadjudicatedExtras}, precision ${n.precisionPct}%; ` +
    `verdict ${n.verdict.ok}/${n.verdict.scored}; family ${n.family.ok}/${n.family.scored}; line-level pointer ${result.mentionRecall.pct}%, file-level ${result.mentionRecall.filePct}% over ${mentions.length} mentions in ${result.mentionRecall.filesPointedAt} files${result.adjudicated ? " [adjudicated]" : " [raw]"}`,
);
