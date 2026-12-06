#!/usr/bin/env bash
# eval/run-one.sh <workflow.ts> <target dir> <out.jsonl> [--param k=v ...]
# One dry run of a workflow with codemod@2.0.0 from .work/engine, isolated HOME, analytics off.
# --param output=full: the run's output is the whole result (findings, report, CBOM, factory), not the summary.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/env.sh"
wf="$1"; tgt="$2"; out="$3"; shift 3
mkdir -p "$(dirname "$out")"
"$CODEMOD_BIN" --disable-analytics workflow run -w "$wf" -t "$tgt" --dry-run --no-interactive --format jsonl --param output=full "$@" >"$out" 2>"${out%.jsonl}.stderr"
rc=$?
node -e '
const fs = require("fs");
const ev = fs.readFileSync(process.argv[1], "utf8").trim().split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return {}; } });
const d = ev.find((e) => e.event === "run_finished");
if (!d) { console.error("no run_finished event"); process.exit(3); }
if (d.status !== "succeeded") { console.error("run", d.status, JSON.stringify(d.error).slice(0, 2000)); process.exit(4); }
' "$out" || { tail -c 2000 "${out%.jsonl}.stderr"; exit 1; }
exit $rc
