#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

TARGET="${DMESH_TARGET:-x86_64-unknown-linux-musl}"
RELEASE="${CARGO_TARGET_DIR:-$PWD/target}/$TARGET/release"
export RUSTUP_AUTO_INSTALL=0

if [[ -z ${OPT:-} ]]; then
    [[ -d ${HOME:-}/opt ]] && OPT="$HOME/opt" || OPT=/opt
fi

use_env() {
    local env=$1 ref=$2 check=${3:-}
    [[ -n $check ]] && command -v "$check" >/dev/null 2>&1 && return 0
    [[ -r "$OPT/$env/bin/activate" ]] && { . "$OPT/$env/bin/activate"; return 0; }
    printf 'Missing %s. Setup:\n  nix build %s -o %s/%s\n' "$env" "$ref" "$OPT" "$env" >&2
    return 1
}

build() {
    use_env rust-dev "github:costinm/ssh-mesh?dir=devenv#rust-dev" cargo
    CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-musl-gcc}" \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="${CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER:-musl-gcc}" \
    cargo build --release --target "$TARGET" \
        -p lmesh -p mesh-uart -p mesh-tun -p dmeshtui -p android-control

    local target_dir="${CARGO_TARGET_DIR:-$PWD/target}" service
    for service in lmesh mesh-uart; do
        mkdir -p "$target_dir/home/$service/bin"
        ln -sfn "$RELEASE/$service" "$target_dir/home/$service/bin/$service"
    done
    install -Dm644 -t "$target_dir/home/lmesh/etc/schemas" crates/lmesh/resources/net-status.cel
}

dist() {
    local dest="${1:-target/dist}" wpa_dir="${DMESH_WPA_SUPPLICANT_DIR:-}" nix_bin="" tool
    rm -rf "$dest"
    install -Dm755 -t "$dest/bin" \
        "$RELEASE/lmesh" "$RELEASE/mesh-uart" "$RELEASE/mesh-tun" \
        "$RELEASE/dmeshtui" "$RELEASE/android-control-cli"

    if [[ -z $wpa_dir ]]; then
        nix_bin="$(command -v nix || true)"
        [[ -z $nix_bin && -x /nix/var/nix/profiles/default/bin/nix ]] && nix_bin=/nix/var/nix/profiles/default/bin/nix
        if [[ -n $nix_bin ]]; then
            wpa_dir="$(NIX_CONFIG="${NIX_CONFIG:-experimental-features = nix-command flakes}" \
                "$nix_bin" build --offline --no-write-lock-file --no-link --print-out-paths \
                "path:$PWD#wpa-supplicant-nan" 2>/dev/null || true)"
        fi
    fi
    if [[ -n $wpa_dir && -d $wpa_dir ]]; then
        for tool in wpa_supplicant wpa_cli; do
            if [[ -x "$wpa_dir/sbin/$tool" ]]; then
                install -Dm755 "$wpa_dir/sbin/$tool" "$dest/bin/$tool"
            elif [[ -x "$wpa_dir/bin/$tool" ]]; then
                install -Dm755 "$wpa_dir/bin/$tool" "$dest/bin/$tool"
            elif [[ -n ${DMESH_WPA_SUPPLICANT_DIR:-} ]]; then
                echo "ERROR: missing $tool in $wpa_dir" >&2
                return 1
            fi
        done
    elif [[ -n ${DMESH_WPA_SUPPLICANT_DIR:-} ]]; then
        echo "ERROR: DMESH_WPA_SUPPLICANT_DIR not found: $wpa_dir" >&2
        return 1
    fi

    install -Dm644 crates/lmesh/resources/net-status.cel \
        "$dest/share/mesh/schemas/lmesh/1/net-status.cel"
    if [[ -f crates/lmesh/resources/schema.fval ]]; then
        install -Dm644 crates/lmesh/resources/schema.fval \
            "$dest/share/mesh/schemas/lmesh/1/schema.fval"
        if [[ -f crates/lmesh/resources/schema.min.fval ]]; then
            install -Dm644 crates/lmesh/resources/schema.min.fval \
                "$dest/share/mesh/schemas/lmesh/1/schema.min.fval"
        fi
    else
        local fval_gen="${DMESH_API_GEN:-}"
        if [[ -z $fval_gen ]]; then
            local fval_dir="${DMESH_FVAL_DIR:-${FVAL_DIR:-$PWD/../fval}}"
            for cand in "$fval_dir/target/release/fval-gen" "$fval_dir/target/debug/fval-gen"; do
                if [[ -x $cand ]]; then
                    fval_gen="$cand"
                    break
                fi
            done
        fi
        [[ -n $fval_gen ]] || fval_gen="$(command -v fval-gen || true)"
        if [[ -z $fval_gen ]]; then
            echo "ERROR: missing crates/lmesh/resources/schema.fval and fval-gen not found" >&2
            return 1
        fi
        local -a proto_args=()
        local name tmp_dir ssh_mesh_dir="${DMESH_SSH_MESH_DIR:-$PWD/../rust/ssh-mesh}"
        for name in lmesh transport discovery radio-telemetry ble companion provision net uart; do
            proto_args+=(--proto "proto/$name.proto")
        done
        for ssh_proto in probe telemetry; do
            if [[ -f "$ssh_mesh_dir/proto/$ssh_proto.proto" ]]; then
                proto_args+=(--proto "$ssh_mesh_dir/proto/$ssh_proto.proto")
            fi
        done
        tmp_dir="$(mktemp -d)"
        "$fval_gen" "${proto_args[@]}" --out-schema-dir "$tmp_dir" --out-schema-stem lmesh || { rm -rf "$tmp_dir"; return 1; }
        install -Dm644 "$tmp_dir/lmesh.schema.fval" "$dest/share/mesh/schemas/lmesh/1/schema.fval"
        install -Dm644 "$tmp_dir/lmesh.min.fval" "$dest/share/mesh/schemas/lmesh/1/schema.min.fval"
        rm -rf "$tmp_dir"
    fi
    install -Dm644 crates/lmesh/mesh-init/lmesh.toml "$dest/etc/mesh-init/lmesh.toml"
    ln -sfn ../share/mesh/schemas "$dest/etc/schemas"
}

cfs() {
    local image="${1:-dmesh}"
    dist
    use_env rust-dev "github:costinm/ssh-mesh?dir=devenv#rust-dev" cfs
    command cfs import --normalize --image "$image" target/dist
}

target_triple() {
    case "$1" in
        arm64-v8a) echo "aarch64-linux-android" ;;
        armeabi-v7a) echo "armv7-linux-androideabi" ;;
        x86) echo "i686-linux-android" ;;
        x86_64) echo "x86_64-linux-android" ;;
        *) echo "Unsupported Android ABI: $1" >&2; exit 1 ;;
    esac
}

build_android_pkg() {
    local pkg=$1 lib=$2 build_type=$3 abis=$4 apps=$5 abi triple so dst app
    local target_dir="${CARGO_TARGET_DIR:-$PWD/target}"
    for app in $apps; do
        rm -f "android/$app/src/main/jniLibs"/*/lib"$lib".so
    done
    for abi in $abis; do
        triple="$(target_triple "$abi")"
        cargo ndk -t "$abi" -P 28 build -p "$pkg" --lib --release
        so="$target_dir/$triple/release/lib$lib.so"
        for app in $apps; do
            dst="android/$app/src/main/jniLibs/$abi/lib$lib.so"
            install -Dm755 "$so" "$dst"
            if [[ $build_type == release ]]; then
                "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip" --strip-unneeded "$dst"
            fi
        done
    done
}

android() {
    local build_type="${1:-release}" ui_apps="" app
    [[ $build_type == debug || $build_type == release ]] || { echo "Usage: scripts/build.sh android [debug|release]" >&2; exit 2; }
    use_env rust-dev "github:costinm/ssh-mesh?dir=devenv#rust-dev" cargo
    use_env android-dev "path:devenv#android-dev" cargo-ndk
    for app in ${DMESH_UI_APPS:-app-chat}; do
        [[ $app == app-dmesh ]] || ui_apps="$ui_apps $app"
    done
    find android/app-dmesh/src/main/jniLibs -name libdmeshui.so -type f -delete 2>/dev/null || true
    build_android_pkg dmesh-android dmesh "$build_type" "${DMESH_ANDROID_ABIS:-arm64-v8a}" "${DMESH_JNILIB_APPS:-app-dmesh}"
    build_android_pkg dmeshtui-android dmeshui "$build_type" "${DMESH_UI_ANDROID_ABIS:-arm64-v8a}" "${ui_apps:-app-chat}"
}

case "${1:-build}" in
    build|musl) build ;;
    dist) shift; dist "$@" ;;
    cfs) shift; cfs "$@" ;;
    android|android-libs) shift; android "$@" ;;
    *) echo "Usage: scripts/build.sh [build|dist|cfs|android]" >&2; exit 2 ;;
esac
