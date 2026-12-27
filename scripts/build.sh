#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

TARGET="${DMESH_TARGET:-x86_64-unknown-linux-musl}"
RELEASE="${CARGO_TARGET_DIR:-$PWD/target}/$TARGET/release"
export CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-true}"
export RUSTUP_AUTO_INSTALL=0

use_env() {
    local env=$1 ref=$2 check=${3:-} p
    [[ -n $check ]] && command -v "$check" >/dev/null 2>&1 && return 0
    for p in "${HOME:-}/opt/$env/bin/activate" "/mnt/$env/bin/activate" "/opt/$env/bin/activate"; do
        if [[ -r $p ]]; then . "$p"; return 0; fi
    done
    printf 'Missing %s. Setup:\n  nix build %s -o ~/opt/%s\n' "$env" "$ref" "$env" >&2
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
        mkdir -p "$target_dir/home/$service/bin" "$target_dir/home/$service/etc/schemas"
        ln -sfn "$RELEASE/$service" "$target_dir/home/$service/bin/$service"
        cp -f "crates/$service/resources/tools.json" "$target_dir/home/$service/etc/schemas/tools.json"
        if [[ -f "crates/$service/resources/api.cbor" ]]; then
            cp -f "crates/$service/resources/api.cbor" "$target_dir/home/$service/etc/schemas/api.cbor"
        fi
    done
    cp -f crates/lmesh/resources/{schema.fval,net-status.cel} "$target_dir/home/lmesh/etc/schemas/"
    cp -f crates/mesh-uart/resources/schema.fval "$target_dir/home/mesh-uart/etc/schemas/"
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
            fi
        done
    fi

    install -Dm644 -t "$dest/share/mesh/schemas/lmesh/1" \
        crates/lmesh/resources/{tools.json,api.cbor,schema.fval,net-status.cel}
    install -Dm644 -t "$dest/share/mesh/schemas/mesh-uart/1" \
        crates/mesh-uart/resources/{tools.json,api.cbor,schema.fval}
    install -Dm644 crates/lmesh/mesh-init/lmesh.toml "$dest/etc/mesh-init/lmesh.toml"
    ln -sfn ../share/mesh/schemas "$dest/etc/schemas"
}

cfs() {
    local image="${1:-dmesh}"
    dist
    PATH="$PATH:${HOME:-}/opt/cfs/bin:/mnt/cfs/bin:/opt/cfs/bin" \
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
