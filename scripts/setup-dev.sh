#!/usr/bin/env bash
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -gt 1 || ${1:-} == --help || ${1:-} == -h ]]; then
    echo "Usage: setup-dev.sh [DIR] (default: ~/opt)"
    [[ $# -le 1 ]] && exit 0 || exit 2
fi
mkdir -p "${1:-${DEV_ROOT:-$HOME/opt}}"
export DEV_ROOT="$(cd "${1:-${DEV_ROOT:-$HOME/opt}}" && pwd)"
ssh="${DMESH_SSH_MESH_DIR:-${SSH_MESH_DIR:-}}"
if [[ -z "$ssh" ]]; then
    for candidate in "$REPO/../ssh-mesh" "$REPO/../rust/ssh-mesh"; do
        if [[ -f "$candidate/scripts/setup-dev.sh" ]]; then ssh="$candidate"; break; fi
    done
fi
[[ -f "$ssh/scripts/setup-dev.sh" ]] || { echo "Set DMESH_SSH_MESH_DIR to an ssh-mesh checkout" >&2; exit 1; }
DMESH_DIR="$REPO" bash "$ssh/scripts/setup-dev.sh" "$DEV_ROOT"
export SSH_MESH_DEV="${SSH_MESH_DEV:-$DEV_ROOT/ssh-mesh-dev}"
export NIX_CONFIG="${NIX_CONFIG:-experimental-features = nix-command flakes}"
nix build "$REPO#deps" --out-link "$SSH_MESH_DEV/nix/dmesh-deps"
nix build "$REPO#android-sdk" --out-link "$DEV_ROOT/android-sdk"
mkdir -p "$REPO/target"
{
    printf 'export DEV_ROOT=${DEV_ROOT:-%q}\n' "$DEV_ROOT"
    printf 'export SSH_MESH_DEV=${SSH_MESH_DEV:-%q}\n' "$SSH_MESH_DEV"
    printf 'export RUST_SDK_ROOT=${RUST_SDK_ROOT:-%q}\n' "${RUST_SDK_ROOT:-$DEV_ROOT/rust}"
    printf 'export DMESH_SSH_MESH_DIR=${DMESH_SSH_MESH_DIR:-%q}\n' "$(cd "$ssh" && pwd -P)"
    printf 'export DMESH_NIX_PROFILE=${DMESH_NIX_PROFILE:-%q}\n' "$SSH_MESH_DEV/nix/dmesh-deps"
} > "$REPO/target/setup-env.sh"
cd "$REPO"
. ./env.sh
# Explicit setup may populate the cache; builds only consume it.
DMESH_SETUP_FETCH=1 ./scripts/build.sh setup-fetch
echo "Ready. Run ./scripts/build.sh."
