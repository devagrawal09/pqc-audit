#!/usr/bin/env bash
# eval/clone-targets.sh — shallow-fetch every target in eval/targets.tsv at its pinned commit into .work/targets/<name>.
# Nothing outside .work/ is written. No hooks run.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/.work/targets"
mkdir -p "$DEST"
export GIT_TERMINAL_PROMPT=0
while IFS=$'\t' read -r name repo commit set; do
  [[ -z "$name" || "$name" == \#* ]] && continue
  d="$DEST/$name"
  if [[ -d "$d/.git" && "$(git -C "$d" rev-parse HEAD 2>/dev/null)" == "$commit" ]]; then echo "ok   $name already at ${commit:0:8}"; continue; fi
  rm -rf "$d" && mkdir -p "$d"
  git -C "$d" init -q
  git -C "$d" config core.hooksPath /dev/null
  git -C "$d" remote add origin "$repo"
  git -C "$d" fetch -q --depth 1 origin "$commit"
  git -C "$d" -c advice.detachedHead=false checkout -q FETCH_HEAD
  echo "ok   $name @ $(git -C "$d" rev-parse --short=8 HEAD) ($(git -C "$d" ls-files | wc -l | tr -d ' ') files)"
done <"$ROOT/eval/targets.tsv"
