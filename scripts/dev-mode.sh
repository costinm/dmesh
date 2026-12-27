#!/usr/bin/env bash
# Explicit local-dev mode toggle for the sibling ssh-mesh checkout.
#
#   scripts/dev-mode.sh on      write the [patch] override block into
#                               .cargo/config.toml and install the
#                               check-only pre-commit hook
#   scripts/dev-mode.sh off     remove both (git-pinned standalone mode)
#   scripts/dev-mode.sh status  show override, hook, sibling, and lockfile state
#
# Activate rust-dev (. ~/opt/rust-dev/bin/activate) before running cargo.
# scripts/build.sh follows it by default; DMESH_USE_LOCAL_SSH_MESH=1/0
# (or CI=true) overrides for a single run.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

cfg="$REPO/.cargo/config.toml"
hook_src="$REPO/scripts/pre-commit.sh"
UPSTREAM_CRATES='^(ssh-mesh|mesh|mesh-api|mesh-cel|fval|frpc|fval-schema|fval-convert|fval-gen|micro-cel|quic-base|quic-link|quic-mux|quic-relay|quic-tools)$'

resolve_fval() {
    local dir="${DMESH_FVAL_DIR:-${FVAL_DIR:-}}"
    if [ -z "$dir" ] && [ -f "$REPO/../fval/crates/fval/Cargo.toml" ]; then
        dir="$REPO/../fval"
    fi
    if [ -n "$dir" ] && [ -f "$dir/crates/fval/Cargo.toml" ]; then
        (cd "$dir" && pwd -P)
        return 0
    fi
    return 1
}

resolve_sibling() {
    local dir="${DMESH_SSH_MESH_DIR:-}"
    if [ -z "$dir" ]; then
        local candidate
        for candidate in "$REPO/../rust/ssh-mesh" "$REPO/../ssh-mesh"; do
            if [ -f "$candidate/crates/ssh-mesh/Cargo.toml" ] \
                && [ -f "$candidate/crates/mesh/Cargo.toml" ]; then
                dir="$candidate"
                break
            fi
        done
    fi
    if [ -n "$dir" ] && [ -f "$dir/crates/ssh-mesh/Cargo.toml" ] \
        && [ -f "$dir/crates/mesh/Cargo.toml" ]; then
        (cd "$dir" && pwd -P)
        return 0
    fi
    return 1
}

hooks_dir() {
    command -v git >/dev/null 2>&1 || return 1
    local d
    d="$(git -C "$REPO" rev-parse --git-path hooks 2>/dev/null)" || return 1
    [ -n "$d" ] || return 1
    case "$d" in
        /*) printf '%s\n' "$d" ;;
        *) printf '%s\n' "$REPO/$d" ;;
    esac
}

hook_is_ours() {
    local hd h target expected
    hd="$(hooks_dir)" || return 1
    h="$hd/pre-commit"
    [ -L "$h" ] || return 1
    target="$(readlink -f "$h" 2>/dev/null || true)"
    expected="$(readlink -f "$hook_src" 2>/dev/null || printf '%s' "$hook_src")"
    [ "$target" = "$expected" ]
}

lock_has_dev_artifacts() {
    local lock="$1"
    awk -v pat="$UPSTREAM_CRATES" '
        function flush_pkg() {
            if (in_pkg && pkg_name ~ pat && !has_source) { err = 1 }
        }
        { gsub(/\r$/, "") }
        /^[[:space:]]*\[\[package\]\][[:space:]]*$/ {
            flush_pkg()
            in_pkg = 1
            pkg_name = ""
            has_source = 0
            next
        }
        /^[[:space:]]*\[\[patch\.unused\]\][[:space:]]*$/ {
            flush_pkg()
            in_pkg = 0
            err = 1
            next
        }
        /^[[:space:]]*\[\[/ {
            flush_pkg()
            in_pkg = 0
            next
        }
        in_pkg && /^name[[:space:]]*=[[:space:]]*"/ {
            split($0, parts, "\"")
            pkg_name = parts[2]
            next
        }
        in_pkg && /^source[[:space:]]*=/ {
            has_source = 1
            next
        }
        END {
            flush_pkg()
            exit err
        }
    ' "$lock"
}

remove_block() {
    [ -f "$cfg" ] || return 0
    sed '/# BEGIN LOCAL DEV OVERRIDE/,/# END LOCAL DEV OVERRIDE/d' \
        "$cfg" > "$cfg.tmp"
    if grep -q '[^[:space:]]' "$cfg.tmp"; then
        cp "$cfg.tmp" "$cfg"
    else
        rm -f "$cfg"
        rmdir "$REPO/.cargo" 2>/dev/null || true
    fi
    rm -f "$cfg.tmp"
}

case "${1:-status}" in
on)
    dir="$(resolve_sibling)" || {
        echo "dev-mode: no ssh-mesh sibling checkout found; set DMESH_SSH_MESH_DIR" >&2
        exit 1
    }
    fval_dir="$(resolve_fval)" || {
        echo "dev-mode: no fval sibling checkout found; set DMESH_FVAL_DIR or FVAL_DIR" >&2
        exit 1
    }
    remove_block
    mkdir -p "$REPO/.cargo"
    url="${SSH_MESH_GIT_URL:-https://github.com/costinm/ssh-mesh}"
    fval_url="${FVAL_GIT_URL:-https://github.com/costinm/fval}"
    cat >> "$cfg" <<EOF
# BEGIN LOCAL DEV OVERRIDE
[patch."$url"]
ssh-mesh = { path = "$dir/crates/ssh-mesh" }
mesh = { path = "$dir/crates/mesh" }
quic-base = { path = "$dir/crates/quic-base" }
quic-mux = { path = "$dir/crates/quic-mux" }
quic-link = { path = "$dir/crates/quic-link" }
quic-relay = { path = "$dir/crates/quic-relay" }
quic-tools = { path = "$dir/crates/quic-tools" }

[patch."$fval_url"]
fval = { path = "$fval_dir/crates/fval" }
frpc = { path = "$fval_dir/crates/frpc" }
fval-schema = { path = "$fval_dir/crates/fval-schema" }
fval-convert = { path = "$fval_dir/crates/fval-convert" }
micro-cel = { path = "$fval_dir/crates/cel" }
# END LOCAL DEV OVERRIDE
EOF
    hd="$(hooks_dir || true)"
    if [ -n "$hd" ]; then
        h="$hd/pre-commit"
        if [ ! -e "$h" ] && [ ! -L "$h" ]; then
            ln -s "$hook_src" "$h"
        elif hook_is_ours; then
            ln -sfn "$hook_src" "$h"
        else
            echo "dev-mode: note: leaving the existing hook at $h untouched" >&2
        fi
    fi
    echo "dev-mode: local dev ON (ssh-mesh: $dir, fval: $fval_dir)"
    ;;
off)
    remove_block
    if hook_is_ours; then
        rm -f "$(hooks_dir)/pre-commit"
    fi
    echo "dev-mode: local dev OFF (git-pinned)"
    ;;
status)
    if [ -f "$cfg" ] && grep -q '^# BEGIN LOCAL DEV OVERRIDE$' "$cfg"; then
        echo "patch block: ON"
    else
        echo "patch block: off"
    fi
    if hook_is_ours 2>/dev/null; then
        echo "pre-commit hook: installed"
    else
        echo "pre-commit hook: not installed"
    fi
    if dir="$(resolve_sibling)"; then
        echo "ssh-mesh sibling: $dir"
    else
        echo "ssh-mesh sibling: none"
    fi
    if fval_dir="$(resolve_fval)"; then
        echo "fval sibling: $fval_dir"
    else
        echo "fval sibling: none"
    fi
    if [ -f "$REPO/Cargo.lock" ] && ! lock_has_dev_artifacts "$REPO/Cargo.lock"; then
        echo "lockfiles: local-dev artifacts in Cargo.lock"
    else
        echo "lockfiles: clean"
    fi
    ;;
*)
    echo "Usage: scripts/dev-mode.sh on|off|status" >&2
    exit 2
    ;;
esac