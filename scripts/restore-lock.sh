#!/usr/bin/env bash
# Re-resolve Cargo.lock against the git-pinned ssh-mesh sources.
#
# Building with the local sibling [patch] override flips the patched crates'
# lock entries from their git pin to path sources. This script undoes only
# that flip (cargo re-resolves with the patch block removed) and preserves
# unrelated lockfile changes. Used by scripts/pre-commit.sh.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
# shellcheck disable=SC1091
. ./env.sh

cfg="$REPO/.cargo/config.toml"
bak="$(mktemp "${TMPDIR:-/tmp}/dmesh-lock-cfg.XXXXXX")"
if [ -f "$cfg" ]; then cp -p "$cfg" "$bak"; else : > "$bak"; fi

restore_cfg() {
    if [ -s "$bak" ]; then
        mkdir -p "$REPO/.cargo"
        cp -p "$bak" "$cfg"
    else
        rm -f "$cfg"
        rmdir "$REPO/.cargo" 2>/dev/null || true
    fi
    rm -f "$bak"
}
trap restore_cfg EXIT

# Strip the local dev override so cargo resolves from the git pins.
if [ -f "$cfg" ]; then
    sed '/# BEGIN LOCAL DEV OVERRIDE/,/# END LOCAL DEV OVERRIDE/d' "$cfg" > "$cfg.tmp"
    if grep -q '[^[:space:]]' "$cfg.tmp"; then
        cp "$cfg.tmp" "$cfg"
    else
        rm -f "$cfg"
        rmdir "$REPO/.cargo" 2>/dev/null || true
    fi
    rm -f "$cfg.tmp"
fi

before="$(mktemp "${TMPDIR:-/tmp}/dmesh-lock.XXXXXX")"
cp -p Cargo.lock "$before"
if CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-true}" \
    cargo metadata --format-version 1 >/dev/null; then
    :
else
    cp -p "$before" Cargo.lock
    rm -f "$before"
    echo "restore-lock: cargo re-resolution failed; Cargo.lock untouched" >&2
    exit 1
fi

if cmp -s "$before" Cargo.lock; then
    echo "restore-lock: Cargo.lock already matches the git-pinned resolution"
else
    echo "restore-lock: restored git-pinned ssh-mesh sources in Cargo.lock"
fi
rm -f "$before"