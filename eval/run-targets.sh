#!/usr/bin/env bash
# eval/run-targets.sh <stage> [target names...]
# Runs the workflow twice on each target (default: every target in eval/targets.tsv), dry run, from the
# clones in .work/targets. Per run: wall time and peak RSS; then checks that the two outputs are
# identical and that the target is untouched (HEAD, index, `git status --porcelain --ignored`).
# Writes .work/runs/<stage>/<name>/run{1,2}.jsonl and results/<stage>/runs.tsv.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
stage="$1"; shift
names=("$@")
if [[ ${#names[@]} -eq 0 ]]; then
  while IFS=$'\t' read -r name _; do [[ -z "$name" || "$name" == \#* ]] || names+=("$name"); done <"$ROOT/eval/targets.tsv"
fi
mkdir -p "$ROOT/results/$stage"
tsv="$ROOT/results/$stage/runs.tsv"
[[ -f "$tsv" ]] || printf 'target\tcommit\trun1_s\trun2_s\tpeak_rss_mib\tidentical\tuntouched\toutput_bytes\n' >"$tsv"
for name in "${names[@]}"; do
  t="$ROOT/.work/targets/$name"
  out="$ROOT/.work/runs/$stage/$name"
  mkdir -p "$out"
  head=$(git -C "$t" rev-parse HEAD)
  before=$( { git -C "$t" rev-parse HEAD; git -C "$t" ls-files -s | shasum -a 256; git -C "$t" status --porcelain --ignored; } | shasum -a 256 | cut -d' ' -f1)
  times=()
  rss=0
  for i in 1 2; do
    s=$(date +%s.%N 2>/dev/null || date +%s)
    /usr/bin/time -l "$ROOT/eval/run-one.sh" "${WORKFLOW:-$ROOT/workflow.ts}" "$t" "$out/run$i.jsonl" --param "name=$name" --param format=factory 2>"$out/time$i.txt" >/dev/null
    e=$(date +%s.%N 2>/dev/null || date +%s)
    times+=("$(node -e "console.log((${e}-${s}).toFixed(1))")")
    r=$(awk '/maximum resident set size/ {print $1}' "$out/time$i.txt")
    [[ -n "$r" && "$r" -gt "$rss" ]] && rss=$r
  done
  after=$( { git -C "$t" rev-parse HEAD; git -C "$t" ls-files -s | shasum -a 256; git -C "$t" status --porcelain --ignored; } | shasum -a 256 | cut -d' ' -f1)
  same=$(node -e '
    const fs = require("fs");
    const out = (f) => { const ev = fs.readFileSync(f, "utf8").trim().split("\n").map((l) => JSON.parse(l)); const d = ev.find((e) => e.event === "run_finished"); return d && d.status === "succeeded" ? JSON.stringify(d.output) : "FAILED:" + (d ? d.error : "no event"); };
    const a = out(process.argv[1]), b = out(process.argv[2]);
    console.log(a.startsWith("FAILED") ? a.slice(0, 200).replace(/\s+/g, " ") : a === b ? "yes" : "NO");
  ' "$out/run1.jsonl" "$out/run2.jsonl")
  bytes=$(wc -c <"$out/run1.jsonl" | tr -d ' ')
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "${head:0:8}" "${times[0]}" "${times[1]}" "$((rss / 1048576))" "$same" "$([[ "$before" == "$after" ]] && echo yes || echo NO)" "$bytes" | tee -a "$tsv"
done
