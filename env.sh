# Source from the DMesh repository root before Cargo, Nix, or Android
# commands. All mutable build state stays under target/.

if [ -n "${BASH_SOURCE:-}" ]; then
    _dmesh_env_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
else
    _dmesh_env_dir="$(pwd)"
fi

export DMESH_REPO="${DMESH_REPO:-${_dmesh_env_dir}}"
if [ -f "$DMESH_REPO/target/setup-env.sh" ]; then
    . "$DMESH_REPO/target/setup-env.sh"
fi
export DEV_ROOT="${DEV_ROOT:-${HOME}/opt}"

_dmesh_target_base="$DMESH_REPO/target"
_dmesh_cache_base="${HOME:-/tmp}/.cache/ws/dmesh"
_dmesh_cargo_target_dir="$DMESH_REPO/target"

# Auto-detect shared VirtioFS / Android FUSE storage mounts (/storage/emulated, /mnt, etc.)
# and automatically create and redirect build caches/targets to native ext4 filesystem under ~/.cache.
if [ -d "$_dmesh_cache_base" ]; then
    _dmesh_target_base="$_dmesh_cache_base"
    _dmesh_cargo_target_dir="$_dmesh_cache_base/target"
elif [[ "$DMESH_REPO" == /storage/* || "$DMESH_REPO" == /mnt/* ]]; then
    mkdir -p "$_dmesh_cache_base" 2>/dev/null || true
    if [ -d "$_dmesh_cache_base" ]; then
        _dmesh_target_base="$_dmesh_cache_base"
        _dmesh_cargo_target_dir="$_dmesh_cache_base/target"
    fi
fi
mkdir -p "${_dmesh_target_base}" 2>/dev/null || true
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-${_dmesh_target_base}/cache}"
export XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-${_dmesh_target_base}/config}"
export XDG_DATA_HOME="${XDG_DATA_HOME:-${_dmesh_target_base}/share}"
export XDG_STATE_HOME="${XDG_STATE_HOME:-${_dmesh_target_base}/state}"
export SSH_MESH_DEV="${SSH_MESH_DEV:-${DEV_ROOT}/ssh-mesh-dev}"
_dmesh_rust_root="${RUST_SDK_ROOT:-${DEV_ROOT}/rust}"
if [ -d "${_dmesh_rust_root}/rustup" ] || [ -d "$_dmesh_rust_root" ]; then
    export RUSTUP_HOME="${DMESH_RUSTUP_HOME:-${_dmesh_rust_root}/rustup}"
else
    export RUSTUP_HOME="${DMESH_RUSTUP_HOME:-${_dmesh_target_base}/rustup}"
fi
if [ -d "${SSH_MESH_DEV}/cargo" ] || [ -d "${SSH_MESH_DEV}" ]; then
    export CARGO_HOME="${DMESH_CARGO_HOME:-${SSH_MESH_DEV}/cargo}"
elif [ -d "$_dmesh_rust_root" ]; then
    export CARGO_HOME="${DMESH_CARGO_HOME:-${_dmesh_rust_root}/cargo}"
else
    export CARGO_HOME="${DMESH_CARGO_HOME:-${_dmesh_target_base}/cargo}"
fi
if [ -d "${SSH_MESH_DEV}/etc/schemas" ]; then
    export MESH_SCHEMA_DIR="${MESH_SCHEMA_DIR:-${SSH_MESH_DEV}/etc/schemas}"
elif [ -d "${_dmesh_rust_root}/etc/schemas" ]; then
    export MESH_SCHEMA_DIR="${MESH_SCHEMA_DIR:-${_dmesh_rust_root}/etc/schemas}"
fi
_dmesh_rust_cargo_bin="${_dmesh_rust_root}/cargo/bin"
unset _dmesh_rust_root
export CARGO_TARGET_DIR="${DMESH_CARGO_TARGET_DIR:-${_dmesh_cargo_target_dir}}"
export GRADLE_BUILD_DIR="${GRADLE_BUILD_DIR:-${CARGO_TARGET_DIR}/android-build}"
export GRADLE_USER_HOME="${GRADLE_USER_HOME:-${_dmesh_target_base}/gradle}"
export TMPDIR="/tmp"
export NIX_PROFILE="${DMESH_NIX_PROFILE:-${_dmesh_target_base}/nix/profile}"
export NIX_CONFIG="${NIX_CONFIG:-experimental-features = nix-command flakes}"
# Android SDK lives in $HOME/opt/android-sdk (Nix flake `.#dev-android-sdk` / `.#android-sdk`).
# Keep platform-tools and emulator available after sourcing env.sh, while ADB
# continues to use the caller's normal HOME trust-key location.
if [ -z "${ANDROID_HOME:-}" ]; then
    if [ -n "${DMESH_ANDROID_SDK:-}" ] && [ -d "${DMESH_ANDROID_SDK}/platforms" ]; then
        export ANDROID_HOME="${DMESH_ANDROID_SDK}"
    elif [ -d "${DEV_ROOT}/android-sdk/platforms" ]; then
        export ANDROID_HOME="${DEV_ROOT}/android-sdk"
    elif [ -d "${HOME:-}/opt/dmesh-dev/android-sdk/platforms" ]; then
        export ANDROID_HOME="${HOME}/opt/dmesh-dev/android-sdk"
    else
        export ANDROID_HOME="${_dmesh_target_base}/android-sdk"
    fi
fi
export ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME}}"
export DMESH_ANDROID_SDK="${DMESH_ANDROID_SDK:-${ANDROID_HOME}}"
if [ -z "${ANDROID_NDK_HOME:-}" ] && [ -d "${ANDROID_HOME}/ndk" ]; then
    for _dmesh_ndk_dir in "${ANDROID_HOME}/ndk"/*; do
        [ -d "$_dmesh_ndk_dir" ] && export ANDROID_NDK_HOME="$_dmesh_ndk_dir"
    done
    unset _dmesh_ndk_dir
fi

# Use the same per-service tools.json discovery layout as mesh-cli. An
# explicitly set MESH_TOOLS remains an override for one catalog.
# MESH_SCHEMA_DIR: dmesh-cli (and its schemas/) moved to esp-xip-modules (crates/dmesh-cli) on 2026-10-20; set it there or explicitly.
# Service names such as `lmesh` resolve through mesh-init definitions. This is
# runtime discovery, not a build input; deployments can supply another catalog.
export MESH_SERVICE_DIR="${MESH_SERVICE_DIR:-/home/system/etc/mesh-init}"
export LMESH_CONTROL_SOCKET="${LMESH_CONTROL_SOCKET:-/run/mesh/lmesh/mesh.sock.cbor}"
export DMESH_LMESH_CONTROL_ENDPOINT="${DMESH_LMESH_CONTROL_ENDPOINT:-unix://${LMESH_CONTROL_SOCKET}}"
# NAN gateway routing is experimental/WIP and disabled by default. The
# role-to-device map is retained only for isolated gateway experiments.
# NAN gateway routing is experimental/WIP and disabled by default.
export LMESH_ESP_GATEWAY="${LMESH_ESP_GATEWAY:-}"
export LMESH_ESP_TARGETS="${LMESH_ESP_TARGETS:-lora2=1d4c5e1d,lora3=8e0742c5,lora4=f6fc543d,e5=fcf5c40ef1e8}"

# The esp-wifi-loader checkout: the loader and its tools are run from there (tests/e2e/loader.py).
# The ESP firmware (Main) is built in the esp-xip-modules repository (fw/build.sh), not here.
if [ -z "${ESP_WIFI_LOADER_DIR:-}" ]; then
    for _dmesh_wl_candidate in "$DMESH_REPO/../esp-wifi-loader" /ws/esp-wifi-loader; do
        if [ -x "$_dmesh_wl_candidate/scripts/build.sh" ]; then
            export ESP_WIFI_LOADER_DIR="$(cd "$_dmesh_wl_candidate" && pwd)"
            break
        fi
    done
fi

# DMesh consumes the generic mesh/ssh crates from a sibling checkout when it
# is available. This is discovery only: an explicitly supplied path wins.
if [ -z "${DMESH_SSH_MESH_DIR:-}" ]; then
    for _dmesh_ssh_candidate in "$DMESH_REPO/../rust/ssh-mesh" "$DMESH_REPO/../ssh-mesh"; do
        if [ -f "$_dmesh_ssh_candidate/crates/mesh-cli/Cargo.toml" ]; then
            export DMESH_SSH_MESH_DIR="$_dmesh_ssh_candidate"
            break
        fi
    done
fi

# Python mesh tools are part of the sibling ssh-mesh checkout.  Make them
# available to checked-in DMesh scripts without every caller spelling out a
# PYTHONPATH export.  Deployments without that checkout can still provide an
# explicit SSH_MESH_PYTHON.
if [ -z "${SSH_MESH_PYTHON:-}" ] && [ -n "${DMESH_SSH_MESH_DIR:-}" ] \
    && [ -d "$DMESH_SSH_MESH_DIR/python" ]; then
    export SSH_MESH_PYTHON="$DMESH_SSH_MESH_DIR/python"
fi
if [ -n "${SSH_MESH_PYTHON:-}" ]; then
    export PYTHONPATH="$SSH_MESH_PYTHON${PYTHONPATH:+:$PYTHONPATH}"
fi

# `mesh` is owned and built by the ssh-mesh checkout. DMesh selects it through
# PATH; there is no separate binary override that can select a stale copy.
_dmesh_ssh_mesh_release="${DMESH_SSH_MESH_DIR:-${DMESH_REPO}/../rust/ssh-mesh}/target/x86_64-unknown-linux-musl/release"
if [ -d "$_dmesh_ssh_mesh_release" ]; then
    _dmesh_ssh_mesh_release="$(cd "$_dmesh_ssh_mesh_release" && pwd -P)"
fi

mkdir -p "$XDG_CACHE_HOME" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" \
    "$XDG_STATE_HOME" "$CARGO_HOME" "$RUSTUP_HOME" "$GRADLE_USER_HOME" "$TMPDIR" \
    "$(dirname "$NIX_PROFILE")"

if [ -d "$NIX_PROFILE/bin" ]; then
    # The repo profile contains a BusyBox compatibility `timeout`.  Keep the
    # profile tools available, but let GNU coreutils provide the normal shell
    # utilities (notably `timeout`, whose `--foreground` behaviour is needed
    # by the test harness).
    export PATH="/usr/bin:/bin:$NIX_PROFILE/bin:$PATH"
fi
export PATH=${DMESH_REPO}/target/x86_64-unknown-linux-musl/release:$PATH
[ -d /nix/var/nix/profiles/default/bin ] && export PATH="/nix/var/nix/profiles/default/bin:$PATH"
[ -d "$_dmesh_rust_cargo_bin" ] && export PATH="${_dmesh_rust_cargo_bin}:$PATH"
export PATH="$CARGO_HOME/bin:$PATH"
[ -d "${SSH_MESH_DEV}/bin" ] && export PATH="${SSH_MESH_DEV}/bin:$PATH"
unset _dmesh_rust_cargo_bin
if [ -d "$ANDROID_HOME/platform-tools" ]; then
    export PATH="$ANDROID_HOME/platform-tools:$PATH"
fi
if [ -d "$ANDROID_HOME/emulator" ]; then
    export PATH="$ANDROID_HOME/emulator:$PATH"
fi

# Some ssh-mesh service environments prepend their BusyBox runtime bundle.
# It is not a DMesh build toolchain and causes ordinary commands such as
# `find`, `ps`, and `sed` to silently use the reduced BusyBox implementations.
# Keep the actual ssh-mesh release directory below; remove only this runtime
# bundle from the inherited PATH.
_dmesh_path_clean=""
_dmesh_old_ifs="$IFS"
IFS=:
for _dmesh_path_entry in $PATH; do
    [ "$_dmesh_path_entry" = "/opt/ssh-mesh/bin" ] && continue
    if [ -n "$_dmesh_path_clean" ]; then
        _dmesh_path_clean="$_dmesh_path_clean:$_dmesh_path_entry"
    else
        _dmesh_path_clean="$_dmesh_path_entry"
    fi
done
IFS="$_dmesh_old_ifs"
export PATH="$_dmesh_path_clean"

export PYTHONPATH="$DMESH_REPO${PYTHONPATH:+:$PYTHONPATH}"

# Defaults for the Wi-Fi flash control plane.  Scripts can be read and run
# without repeating the AP/server details; override these for another lab.
export DMESH_FLASH_SERVER="${DMESH_FLASH_SERVER:-10.78.0.1}"
export DMESH_FLASH_PORT="${DMESH_FLASH_PORT:-3336}"
export DMESH_FLASH_DEVICE_IP="${DMESH_FLASH_DEVICE_IP:-10.78.84.60}"
export DMESH_FLASH_LOG="${DMESH_FLASH_LOG:-$DMESH_REPO/target/recovery-server/all-${DMESH_FLASH_PORT}.log}"
export DMESH_TIMING_DIR="${DMESH_TIMING_DIR:-$DMESH_REPO/target/evidence}"

# `mesh` is an ssh-mesh artifact. The directory may not exist until the first
# build; keeping it first on PATH lets the same sourced shell use it afterwards.
export PATH="$_dmesh_ssh_mesh_release:$PATH"

# Cargo's rustup proxy must find the matching rustc before the Nix profile's
# host-only rustc, otherwise cross-target standard libraries are ignored.
_dmesh_rust_bin="$RUSTUP_HOME/toolchains/stable-x86_64-unknown-linux-gnu/bin"
if [ -d "$_dmesh_rust_bin" ]; then
    export PATH="$_dmesh_rust_bin:$PATH"
fi

unset _dmesh_env_dir
unset _dmesh_cache_base
unset _dmesh_cargo_target_dir
unset _dmesh_rust_bin
unset _dmesh_ssh_candidate
unset _dmesh_wl_candidate
unset _dmesh_ssh_mesh_release
unset _dmesh_cargo_home
unset _dmesh_rustup_home
unset _dmesh_path_clean
unset _dmesh_old_ifs
unset _dmesh_path_entry
export DMESH_ENV_LOADED=1
