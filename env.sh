# source env.sh — isolated environment for every run (temp HOME, caches, no analytics).
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
W="$ROOT/.work"
mkdir -p "$W/home" "$W/npm-cache" "$W/tmp" "$W/engine"
export HOME="$W/home"
export XDG_CONFIG_HOME="$W/home/.config" XDG_CACHE_HOME="$W/home/.cache" XDG_DATA_HOME="$W/home/.local/share" XDG_STATE_HOME="$W/home/.local/state"
export TMPDIR="$W/tmp" npm_config_cache="$W/npm-cache" npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false
export DO_NOT_TRACK=1 HUSKY=0 RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true GIT_CONFIG_NOSYSTEM=1 CODEMOD_DISABLE_ANALYTICS=1
export CODEMOD_BIN="${CODEMOD_BIN:-$W/engine/node_modules/.bin/codemod}"
