#!/bin/bash
# Build DMesh Linux MUSL binaries and manage the repo-local Nix profile.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
. "$SCRIPT_DIR/env.sh"
cd "$DMESH_REPO"
export CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-true}"
export RUSTUP_AUTO_INSTALL=0

profile="${NIX_PROFILE:-${DMESH_NIX_PROFILE:-$DMESH_REPO/target/nix/profile}}"
ssh_mesh_url="${SSH_MESH_GIT_URL:-https://github.com/costinm/ssh-mesh}"
fval_url="${FVAL_GIT_URL:-https://github.com/costinm/fval}"

if [ -z "${DMESH_USE_LOCAL_SSH_MESH:-}" ]; then
    if [ -n "${MESH_USE_LOCAL_DEPS:-}" ]; then
        DMESH_USE_LOCAL_SSH_MESH="$MESH_USE_LOCAL_DEPS"
    else
        case "${CI:-}" in
            1|true|TRUE|yes|YES) DMESH_USE_LOCAL_SSH_MESH=0 ;;
            *)
                # Default follows the explicit dev-mode state written by
                # scripts/dev-mode.sh; no implicit sibling switching.
                if [ -f "$DMESH_REPO/.cargo/config.toml" ] \
                    && grep -q '^# BEGIN LOCAL DEV OVERRIDE$' \
                        "$DMESH_REPO/.cargo/config.toml" 2>/dev/null; then
                    DMESH_USE_LOCAL_SSH_MESH=1
                else
                    DMESH_USE_LOCAL_SSH_MESH=0
                fi
                ;;
        esac
    fi
fi

resolve_cargo() {
    local cargo_bin

    cargo_bin="$(command -v cargo || true)"
    if [ -z "$cargo_bin" ]; then
        echo "Missing Cargo in the DMesh environment; run scripts/build.sh deps" >&2
        return 1
    fi
    printf '%s\n' "$cargo_bin"
}

DMESH_CARGO_BIN="$(resolve_cargo 2>/dev/null || true)"

require_dmesh_cargo() {
    if [ -z "$DMESH_CARGO_BIN" ]; then
        DMESH_CARGO_BIN="$(resolve_cargo)"
    fi
}

ensure_rust_toolchain() {
    # Nix rust-sdk is already complete, with MUSL and Android standard libraries.
    if [ -x "$RUSTUP_HOME/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc" ]; then
        export PATH="$RUSTUP_HOME/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH"
        return
    fi
    local rustup_bin="$profile/bin/rustup"
    if [ ! -x "$rustup_bin" ]; then
        rustup_bin="$(command -v rustup || true)"
    fi
    if [ -z "$rustup_bin" ]; then
        echo "Missing rustup; run scripts/build.sh deps or install rustup" >&2
        return 1
    fi

    if ! "$rustup_bin" toolchain list | grep -q '^stable-'; then
        echo "Missing stable Rust; run ./setup-dev.sh" >&2
        return 1
    fi
    if ! "$rustup_bin" target list --installed | grep -qx 'x86_64-unknown-linux-musl'; then
        echo "Missing MUSL Rust target; run ./setup-dev.sh" >&2
        return 1
    fi
    if [ -d "$RUSTUP_HOME/toolchains/stable-x86_64-unknown-linux-gnu/bin" ]; then
        export PATH="$RUSTUP_HOME/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH"
    fi
}

configure_ssh_mesh_override() {
    SSH_MESH_OVERRIDE_ACTIVE=0
    # scripts/dev-mode.sh maintains $DMESH_REPO/.cargo/config.toml (# BEGIN LOCAL DEV OVERRIDE).
    # Re-sync here to support single-run DMESH_USE_LOCAL_SSH_MESH=1/0 overrides, preserving mtime.
    local new_config="$DMESH_REPO/.cargo/config.toml"
    local old_config="$CARGO_HOME/config.toml"
    if [ -f "$old_config" ] && grep -q '# BEGIN DMESH SSH_MESH OVERRIDE' "$old_config" 2>/dev/null; then
        sed -i '/# BEGIN DMESH SSH_MESH OVERRIDE/,/# END DMESH SSH_MESH OVERRIDE/d' "$old_config"
    fi

    local tmp_cfg
    tmp_cfg="$(mktemp "${TMPDIR:-/tmp}/dmesh-build-cfg.XXXXXX")"
    if [ -f "$new_config" ]; then
        sed -e '/# BEGIN LOCAL DEV OVERRIDE/,/# END LOCAL DEV OVERRIDE/d' \
            -e '/# BEGIN DMESH SSH_MESH OVERRIDE/,/# END DMESH SSH_MESH OVERRIDE/d' \
            "$new_config" > "$tmp_cfg"
    else
        : > "$tmp_cfg"
    fi

    local override_dir="${DMESH_SSH_MESH_DIR:-}"
    if [ "${DMESH_USE_LOCAL_SSH_MESH:-0}" = "1" ]; then
        if [ -z "$override_dir" ]; then
            for candidate in "$DMESH_REPO/../rust/ssh-mesh" "$DMESH_REPO/../ssh-mesh"; do
                if [ -f "$candidate/crates/ssh-mesh/Cargo.toml" ] && [ -f "$candidate/crates/mesh/Cargo.toml" ]; then
                    override_dir="$candidate"
                    break
                fi
            done
        fi
        if [ -n "$override_dir" ] \
           && [ -f "$override_dir/crates/ssh-mesh/Cargo.toml" ] \
           && [ -f "$override_dir/crates/mesh/Cargo.toml" ]; then
            override_dir="$(cd "$override_dir" && pwd -P)"
            cat >> "$tmp_cfg" <<EOF
# BEGIN LOCAL DEV OVERRIDE
[patch."$ssh_mesh_url"]
ssh-mesh = { path = "$override_dir/crates/ssh-mesh" }
mesh = { path = "$override_dir/crates/mesh" }
quic-base = { path = "$override_dir/crates/quic-base" }
quic-mux = { path = "$override_dir/crates/quic-mux" }
quic-link = { path = "$override_dir/crates/quic-link" }
quic-relay = { path = "$override_dir/crates/quic-relay" }
quic-tools = { path = "$override_dir/crates/quic-tools" }
EOF
            local fval_dir="${DMESH_FVAL_DIR:-${FVAL_DIR:-}}"
            if [ -z "$fval_dir" ] && [ -f "$DMESH_REPO/../fval/crates/fval/Cargo.toml" ]; then
                fval_dir="$DMESH_REPO/../fval"
            fi
            if [ -n "$fval_dir" ] && [ -f "$fval_dir/crates/fval/Cargo.toml" ]; then
                fval_dir="$(cd "$fval_dir" && pwd -P)"
                cat >> "$tmp_cfg" <<EOF

[patch."$fval_url"]
fval = { path = "$fval_dir/crates/fval" }
frpc = { path = "$fval_dir/crates/frpc" }
fval-schema = { path = "$fval_dir/crates/fval-schema" }
fval-convert = { path = "$fval_dir/crates/fval-convert" }
micro-cel = { path = "$fval_dir/crates/cel" }
EOF
            fi
            cat >> "$tmp_cfg" <<EOF
# END LOCAL DEV OVERRIDE
EOF
            SSH_MESH_OVERRIDE_ACTIVE=1
        fi
    fi

    if grep -q '[^[:space:]]' "$tmp_cfg" 2>/dev/null; then
        mkdir -p "$DMESH_REPO/.cargo"
        if [ ! -f "$new_config" ] || ! cmp -s "$tmp_cfg" "$new_config"; then
            cp "$tmp_cfg" "$new_config"
        fi
    elif [ -f "$new_config" ]; then
        rm -f "$new_config"
        rmdir "$DMESH_REPO/.cargo" 2>/dev/null || true
    fi
    rm -f "$tmp_cfg"
}

api_generated_file() {
    if [ "${DMESH_API_UPDATE:-0}" = 1 ]; then cp "$1" "$2"; else cmp "$1" "$2"; fi
}

check_lmesh_api() {
    local gen_dir="${DMESH_FVAL_DIR:-${FVAL_DIR:-}}"
    local gen_pkg=""
    if [ -z "$gen_dir" ] && [ -f "$DMESH_REPO/../fval/crates/fval-gen/Cargo.toml" ]; then
        gen_dir="$DMESH_REPO/../fval"
    fi
    if [ -n "$gen_dir" ] && [ -f "$gen_dir/crates/fval-gen/Cargo.toml" ]; then
        gen_pkg="fval-gen"
    else
        gen_dir="${DMESH_SSH_MESH_DIR:-}"
        if [ -z "$gen_dir" ]; then
            for candidate in "$DMESH_REPO/../rust/ssh-mesh" "$DMESH_REPO/../ssh-mesh"; do
                if [ -f "$candidate/crates/fval-gen/Cargo.toml" ] || [ -f "$candidate/crates/mesh-api-gen/Cargo.toml" ]; then
                    gen_dir="$candidate"
                    break
                fi
            done
        fi
        if [ -n "$gen_dir" ] && [ -f "$gen_dir/crates/fval-gen/Cargo.toml" ]; then
            gen_pkg="fval-gen"
        elif [ -n "$gen_dir" ] && [ -f "$gen_dir/crates/mesh-api-gen/Cargo.toml" ]; then
            gen_pkg="mesh-api-gen"
        fi
    fi
    if [ -z "$gen_dir" ] || [ -z "$gen_pkg" ]; then
        echo "Missing fval-gen source; set DMESH_FVAL_DIR / FVAL_DIR or DMESH_SSH_MESH_DIR" >&2
        return 1
    fi
    (
        cd "$gen_dir"
        # The generator is owned by the fval checkout; keep its Cargo
        # cache and target policy separate from DMesh just like mesh-cli.
        unset CARGO_TARGET_DIR
        if [ -f ./env.sh ]; then
            . ./env.sh
        fi
        local generated generated_api generated_rust
        generated="$(mktemp)"
        generated_api="$(mktemp)"
        generated_rust="$(mktemp)"
        for group in portable settings nan net; do
            if [ "${DMESH_API_UPDATE:-0}" = 1 ]; then continue; fi
            python3 "$DMESH_REPO/scripts/dmesh_api.py" "$group" "$generated_api" L
            cargo run -p "$gen_pkg" -- --api "$generated_api" --out-tools "$generated"
            jq -e --slurpfile schema "$DMESH_REPO/crates/lmesh/resources/tools.json" '
                all(.[]; . as $tool |
                    any($schema[0].tools[]; . as $installed |
                        $installed.name == $tool.name and
                        $installed["x-component-index"] == $tool["x-component-index"] and
                        $installed["x-method-index"] == $tool["x-method-index"] and
                        all($tool.inputSchema.properties | to_entries[]; . as $field |
                            $installed.inputSchema.properties[$field.key]["x-protobuf-index"] ==
                            $field.value["x-protobuf-index"])))
            ' "$generated" >/dev/null
        done
        python3 "$DMESH_REPO/scripts/dmesh_api.py" linux "$generated_api"
        cargo run -p "$gen_pkg" -- --api "$generated_api" --out-tools "$generated" \
            --out-rust "$generated_rust"
        api_generated_file "$generated_rust" "$DMESH_REPO/crates/lmesh-wifi/src/mesh_core_api.rs"
        python3 "$DMESH_REPO/scripts/dmesh_api.py" portable+net+linux "$generated_api" L
        cargo run -p "$gen_pkg" -- --api "$generated_api" --out-tools "$generated"
        if [ "${DMESH_API_UPDATE:-0}" = 1 ]; then
            python3 "$DMESH_REPO/scripts/generate-lmesh-tools.py" --local-tools "$generated"
        else
            python3 "$DMESH_REPO/scripts/generate-lmesh-tools.py" --check --local-tools "$generated"
        fi
        python3 "$DMESH_REPO/scripts/dmesh_api.py" net "$generated_api" L
        if [ "${DMESH_API_UPDATE:-0}" = 1 ]; then
            cargo run -p "$gen_pkg" -- --api "$generated_api" \
                --out-proto-dir "$DMESH_REPO/proto"
        else
            cargo run -p "$gen_pkg" -- --check --api "$generated_api" \
                --out-proto-dir "$DMESH_REPO/proto"
        fi
        for group in portable+android settings nan; do
            python3 "$DMESH_REPO/scripts/dmesh_api.py" "$group" "$generated_api" A
            if [ "${DMESH_API_UPDATE:-0}" = 1 ]; then
                cargo run -p "$gen_pkg" -- --api "$generated_api" \
                    --out-schema-fval-dir "$DMESH_REPO/android/app-dmesh/src/main/assets/schemas" \
                    --out-proto-dir "$DMESH_REPO/proto"
            else
                cargo run -p "$gen_pkg" -- --check --api "$generated_api" \
                    --out-schema-fval-dir "$DMESH_REPO/android/app-dmesh/src/main/assets/schemas" \
                    --out-proto-dir "$DMESH_REPO/proto"
            fi
        done
        rm -f "$generated" "$generated_api" "$generated_rust"
    )
}

# Generated tagged-CBOR request types are reviewed from API.md and checked in.
# Keep generation behind the repository harness so contributors never need to
# invoke the sibling fval-gen Cargo project by hand.
lmesh_api_generate() {
    DMESH_API_UPDATE=1 check_lmesh_api
    check_lmesh_api
    echo "Root API matches the lmesh and Android platform catalogs"
}

deps() {
    mkdir -p "$(dirname "$profile")"
    nix profile install --profile "$profile" "path:$DMESH_REPO#deps"
    # `install` leaves an already-present local flake entry unchanged.  Refresh
    # it so edits to flake.nix (new tools or toolchain revisions) take effect.
    nix profile upgrade --profile "$profile" --all
    ensure_rust_toolchain
}

configure_musl() {
    local linker
    linker="$profile/bin/x86_64-unknown-linux-musl-gcc"
    if [ ! -x "$linker" ]; then
        linker="$(command -v x86_64-unknown-linux-musl-gcc || true)"
    fi
    if [ -z "$linker" ]; then
        echo "Missing MUSL toolchain; run scripts/build.sh deps" >&2
        return 1
    fi
    export CC_x86_64_unknown_linux_musl="$linker"
    export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$linker"
}

musl() {
    require_dmesh_cargo
    ensure_rust_toolchain
    configure_ssh_mesh_override
    configure_musl
    # Android JNI/UI crates are libraries, not Linux MUSL binaries. Build the
    # device services and terminal UI explicitly so NativeActivity backends
    # are not pulled into the static Linux artifact set. android-control also
    # ships a host CLI (android-control-cli) used to drive ADB pairing/connect.
    "$DMESH_CARGO_BIN" build --release --target x86_64-unknown-linux-musl \
        -p lmesh \
        -p mesh-uart \
        -p mesh-tun \
        -p dmeshtui \
        -p android-control

    local target_dir="${CARGO_TARGET_DIR:-$DMESH_REPO/target}"
    # Keep mesh-init service homes uniform: /home/<service> is provisioned as
    # a symlink to target/home/<service> during development.
    for service in lmesh mesh-uart; do
        mkdir -p "$target_dir/home/$service/bin"
        mkdir -p "$target_dir/home/$service/etc/schemas"
        ln -sfn \
            "$target_dir/x86_64-unknown-linux-musl/release/$service" \
            "$target_dir/home/$service/bin/$service"
        cp "$DMESH_REPO/crates/$service/resources/tools.json" \
            "$target_dir/home/$service/etc/schemas/tools.json"
    done

    if [ "${DMESH_USE_LOCAL_SSH_MESH:-0}" = "1" ]; then
        # `mesh` and `mesh-init` are owned by ssh-mesh. Let its checked-in build
        # wrapper retain both artifacts under ssh-mesh/target; DMesh only supplies
        # the generated lmesh catalog.
        local ssh_mesh_dir="${DMESH_SSH_MESH_DIR:-}"
        if [ -z "$ssh_mesh_dir" ]; then
            for candidate in "$DMESH_REPO/../rust/ssh-mesh" "$DMESH_REPO/../ssh-mesh"; do
                if [ -x "$candidate/scripts/build.sh" ]; then
                    ssh_mesh_dir="$candidate"
                    break
                fi
            done
        fi
        if [ -n "$ssh_mesh_dir" ] && [ -x "$ssh_mesh_dir/scripts/build.sh" ]; then
            (unset CARGO_TARGET_DIR; "$ssh_mesh_dir/scripts/build.sh" rust mesh-cli)
            (unset CARGO_TARGET_DIR; "$ssh_mesh_dir/scripts/build.sh" rust mesh-init)
        fi
    fi
}

check() {
    require_dmesh_cargo
    configure_ssh_mesh_override
    "$DMESH_CARGO_BIN" check --workspace
}

lmesh_check() {
    require_dmesh_cargo
    configure_ssh_mesh_override
    # The UDS control loop lives in the lmesh binary, not its library. Keep
    # the local gate from falsely passing after only checking shared helpers.
    "$DMESH_CARGO_BIN" check -p lmesh --all-targets
    "$DMESH_CARGO_BIN" check -p lmesh-wifi --all-targets
    check_lmesh_api
}

lmesh_test() {
    require_dmesh_cargo
    configure_ssh_mesh_override
    "$DMESH_CARGO_BIN" test -p lmesh
    "$DMESH_CARGO_BIN" test -p lmesh-wifi
    check_lmesh_api
}

lmesh_control_test() {
    require_dmesh_cargo
    configure_ssh_mesh_override
    "$DMESH_CARGO_BIN" test -p lmesh --bin lmesh
    "$DMESH_CARGO_BIN" test -p lmesh-wifi json_rpc_gateway_flattens_params_for_existing_handlers --lib
    check_lmesh_api
}

transport_test() {
    require_dmesh_cargo
    configure_ssh_mesh_override
    "$DMESH_CARGO_BIN" test -p uart-codec --all-features
    "$DMESH_CARGO_BIN" test -p dmesh-rawnan
    "$DMESH_CARGO_BIN" test -p dmesh-discovery --features tokio
}

transport_fuzz_smoke() {
    require_dmesh_cargo
    configure_ssh_mesh_override
    "$DMESH_CARGO_BIN" test -p uart-codec --all-features
}

lmesh_restart() {
    restart_managed_service lmesh
}


target_triple() {
    case "$1" in
        arm64-v8a) echo "aarch64-linux-android" ;;
        armeabi-v7a) echo "armv7-linux-androideabi" ;;
        x86) echo "i686-linux-android" ;;
        x86_64) echo "x86_64-linux-android" ;;
        *)
            echo "ERROR: unsupported Android ABI: $1" >&2
            exit 1
            ;;
    esac
}

detect_android_env() {
    if [ -f "$profile/bin/dmesh-setenv" ]; then
        . "$profile/bin/dmesh-setenv"
    elif command -v dmesh-setenv >/dev/null 2>&1; then
        . "$(command -v dmesh-setenv)"
    elif [ -d "$profile/bin" ]; then
        export PATH="$profile/bin:$PATH"
    fi

    if [ -z "${ANDROID_HOME:-}" ]; then
        echo "ERROR: ANDROID_HOME is unset. Run scripts/build-android.sh deps, then source env.sh." >&2
        exit 1
    fi

    if [ -z "${ANDROID_NDK_HOME:-}" ]; then
        local ndk_dir
        ndk_dir=$(find "$ANDROID_HOME/ndk" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -V | tail -1 || true)
        if [ -z "$ndk_dir" ]; then
            echo "ERROR: No Android NDK found under $ANDROID_HOME/ndk." >&2
            exit 1
        fi
        export ANDROID_NDK_HOME="$ndk_dir"
    fi
}

copy_android_lib() {
    local crate_name="$1"
    local lib_name="$2"
    local android_build_type="$3"
    local abi="$4"
    local triple
    triple="$(target_triple "$abi")"

    local rust_profile="release"
    local target_dir="${CARGO_TARGET_DIR:-$DMESH_REPO/target}"
    local so_path="$target_dir/$triple/$rust_profile/lib$lib_name.so"
    if [ ! -f "$so_path" ]; then
        echo "ERROR: Built library not found at $so_path" >&2
        exit 1
    fi

    local strip_libs="${DMESH_STRIP_ANDROID_LIBS:-}"
    if [ -z "$strip_libs" ]; then
        if [ "$android_build_type" = "release" ]; then
            strip_libs=1
        else
            strip_libs=0
        fi
    fi

    local strip_bin=""
    if [ "$strip_libs" = "1" ]; then
        strip_bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip"
        if [ ! -x "$strip_bin" ]; then
            echo "ERROR: Android llvm-strip not found at $strip_bin" >&2
            exit 1
        fi
    fi

    local app
    for app in ${DMESH_JNILIB_APPS:-app-dmesh}; do
        local jnilib_dir="$DMESH_REPO/android/$app/src/main/jniLibs/$abi"
        local jnilib_so="$jnilib_dir/lib$lib_name.so"
        mkdir -p "$jnilib_dir"
        cp -f "$so_path" "$jnilib_so"
        local copied_size
        copied_size="$(stat -c%s "$jnilib_so")"
        if [ "$strip_libs" = "1" ]; then
            "$strip_bin" --strip-unneeded "$jnilib_so"
            local stripped_size
            stripped_size="$(stat -c%s "$jnilib_so")"
            echo "Copied $crate_name (rust $rust_profile, android $android_build_type) to: $jnilib_so"
            echo "Stripped $jnilib_so: $copied_size -> $stripped_size bytes"
        else
            echo "Copied $crate_name (rust $rust_profile, android $android_build_type, unstripped) to: $jnilib_so ($copied_size bytes)"
        fi
    done
}

clean_android_lib_outputs() {
    local lib_name="$1"
    local app
    for app in ${DMESH_JNILIB_APPS:-app-dmesh}; do
        local jnilib_dir="$DMESH_REPO/android/$app/src/main/jniLibs"
        if [ -d "$jnilib_dir" ]; then
            find "$jnilib_dir" -name "lib$lib_name.so" -type f -delete
        fi
    done
}

clean_app_dmesh_dmeshui() {
    local jnilib_dir="$DMESH_REPO/android/app-dmesh/src/main/jniLibs"
    if [ -d "$jnilib_dir" ]; then
        find "$jnilib_dir" -name 'libdmeshui.so' -type f -delete
    fi
}

copy_dmeshui_android_lib() {
    local requested_apps="${DMESH_UI_APPS:-app-chat}"
    local ui_apps=""
    local app

    for app in $requested_apps; do
        if [ "$app" = "app-dmesh" ]; then
            echo "Skipping dmeshui copy to app-dmesh; dmeshui is owned by app-chat."
            continue
        fi
        ui_apps="$ui_apps $app"
    done

    clean_app_dmesh_dmeshui
    if [ -z "${ui_apps// /}" ]; then
        ui_apps=" app-chat"
    fi

    DMESH_JNILIB_APPS="$ui_apps"         build_rust_android_package dmeshtui-android dmeshui "$1" "$2"
}

build_rust_android_package() {
    local package="$1"
    local lib_name="$2"
    local android_build_type="$3"
    local abi_list="$4"
    local cargo_args=(build -p "$package" --lib --release)

    if [ "$android_build_type" != "debug" ] && [ "$android_build_type" != "release" ]; then
        echo "Usage: $0 android-libs [debug|release]" >&2
        exit 1
    fi

    clean_android_lib_outputs "$lib_name"
    for abi in $abi_list; do
        echo "=== Building $package for $abi (rust release, android $android_build_type) ==="
        cargo ndk -t "$abi" -P 28 "${cargo_args[@]}"
        copy_android_lib "$package" "$lib_name" "$android_build_type" "$abi"
    done
}

build_android_libs() {
    local build_type="${1:-release}"
    detect_android_env
    ensure_rust_toolchain
    require_dmesh_cargo

    local rustup_bin="$profile/bin/rustup"
    if [ ! -x "$rustup_bin" ]; then
        rustup_bin="$(command -v rustup || true)"
    fi
    if [ -n "$rustup_bin" ]; then
        for target in aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android; do
            if ! "$rustup_bin" target list --installed | grep -qx "$target"; then
                echo "Missing Android Rust target $target; run ./setup-dev.sh" >&2
                return 1
            fi
        done
    fi

    echo "Using NDK: $ANDROID_NDK_HOME"
    echo "Using SDK: $ANDROID_HOME"
    echo ""
    configure_ssh_mesh_override
    clean_app_dmesh_dmeshui
    build_rust_android_package dmesh-android dmesh "$build_type" "${DMESH_ANDROID_ABIS:-arm64-v8a}"
    copy_dmeshui_android_lib "$build_type" "${DMESH_UI_ANDROID_ABIS:-arm64-v8a}"
    clean_app_dmesh_dmeshui
}

restart_managed_service() {
    local service="$1"
    local binary="$DMESH_REPO/target/x86_64-unknown-linux-musl/release/$service"
    local old=""
    local new=""
    if [ ! -x "$binary" ]; then
        echo "Missing $service binary; run scripts/build.sh musl" >&2
        return 1
    fi
    old="$(pgrep -n -x "$service" || true)"
    if [ -n "$old" ]; then
        kill -TERM "$old"
    fi
    for _ in $(seq 1 30); do
        new="$(pgrep -n -x "$service" || true)"
        if [ -n "$new" ] && [ "$new" != "$old" ]; then
            echo "$service restarted pid=$new"
            return 0
        fi
        sleep 1
    done
    echo "$service did not restart after pid=${old:-none}" >&2
    return 1
}

case "${1:-musl}" in
    setup-fetch)
        [ "${DMESH_SETUP_FETCH:-0}" = 1 ] || { echo "Use ./setup-dev.sh" >&2; exit 2; }
        configure_ssh_mesh_override
        CARGO_NET_OFFLINE=false "$DMESH_CARGO_BIN" fetch
        ;;
    deps) deps ;;
    musl) musl ;;
    check) check ;;
    lmesh-check) lmesh_check ;;
    lmesh-test) lmesh_test ;;
    lmesh-control-test) lmesh_control_test ;;
    lmesh-api-generate) lmesh_api_generate ;;
    transport-test) transport_test ;;
    transport-fuzz-smoke) transport_fuzz_smoke ;;
    lmesh-restart) lmesh_restart ;;
    android-libs|android-native) shift; build_android_libs "${1:-release}" ;;
    *) echo "Usage: scripts/build.sh {deps|musl|android-libs|check|lmesh-check|lmesh-test|lmesh-control-test|lmesh-api-generate|transport-test|transport-fuzz-smoke|lmesh-restart}" >&2; exit 2 ;;
esac
