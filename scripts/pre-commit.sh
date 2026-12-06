#!/usr/bin/env bash
# Pre-commit hook: keep local-dev patch artifacts out of committed
# Cargo.lock entries. When the staged lock resolves the ssh-mesh crates from
# the sibling checkout (path sources) instead of their git pin, re-resolve it
# git-pinned via scripts/restore-lock.sh and re-stage the result.
set -euo pipefail
repo="$(git rev-parse --show-toplevel)"
cd "$repo"

lock_paths="$(git diff --cached --name-only --diff-filter=ACM)"
case "
$lock_paths
" in
*"
Cargo.lock
"*) ;;
*) exit 0 ;;
esac

# Only relevant while the manifests still reference the ssh-mesh git URL.
grep -q "ssh-mesh" Cargo.toml crates/*/Cargo.toml 2>/dev/null || exit 0

# Patched form: the lock has no git+costinm/ssh-mesh source entries left.
# (Capture first: `grep -q` would SIGPIPE the producer under pipefail.)
staged_lock="$(git show :Cargo.lock)"
case "$staged_lock" in
*'costinm/ssh-mesh'*) exit 0 ;;
esac

echo "pre-commit: Cargo.lock has local-dev patch artifacts; restoring git pins" >&2
scripts/restore-lock.sh >&2
git add Cargo.lock