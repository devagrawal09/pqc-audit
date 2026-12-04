#!/usr/bin/env bash
# eval/fresh.sh <source dir> <name> — copies a fixture into .work/fixtures/<name> as a fresh one-commit git repo; prints its path.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
src="$1"; name="$2"; dst="$ROOT/.work/fixtures/$name"
rm -rf "$dst" && mkdir -p "$dst" && cp -R "$src"/. "$dst"/
git -C "$dst" init -q -b main
git -C "$dst" -c core.hooksPath=/dev/null add -A
git -C "$dst" -c core.hooksPath=/dev/null -c user.name=pqc -c user.email=pqc@example.invalid commit -qm fixture
echo "$dst"
