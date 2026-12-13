#!/bin/bash
# Build, install, and test the DMesh Android apps.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck disable=SC1091
. "$SCRIPT_DIR/env.sh"

DMESH_NIX_PROFILE="${NIX_PROFILE:-${DMESH_NIX_PROFILE:-$SCRIPT_DIR/target/nix/profile}}"
export GRADLE_USER_HOME="${GRADLE_USER_HOME:-$SCRIPT_DIR/target/.gradle}"
export TMPDIR="${TMPDIR:-/tmp}"
mkdir -p "$GRADLE_USER_HOME" "$TMPDIR" 2>/dev/null || true

load_nix_profile_env() {
    if [ -f "$DMESH_NIX_PROFILE/bin/dmesh-setenv" ]; then
        # shellcheck disable=SC1090
        . "$DMESH_NIX_PROFILE/bin/dmesh-setenv"
    elif command -v dmesh-setenv >/dev/null 2>&1; then
        # shellcheck disable=SC1090
        . "$(command -v dmesh-setenv)"
    elif [ -d "$DMESH_NIX_PROFILE/bin" ]; then
        export PATH="$DMESH_NIX_PROFILE/bin:$PATH"
    fi
}

nix_cmd() {
    if command -v nix >/dev/null 2>&1; then
        command -v nix
    elif [ -x /nix/var/nix/profiles/default/bin/nix ]; then
        echo /nix/var/nix/profiles/default/bin/nix
    else
        echo "ERROR: nix not found on PATH." >&2
        exit 1
    fi
}

install_nix_deps() {
    mkdir -p "$(dirname "$DMESH_NIX_PROFILE")"
    "$(nix_cmd)" profile install \
        --profile "$DMESH_NIX_PROFILE" \
        "path:$SCRIPT_DIR#deps"
    # The profile may already contain this local flake.  Upgrade it explicitly
    # so `deps` reflects the current flake.nix instead of silently retaining
    # an earlier closure.
    "$(nix_cmd)" profile upgrade --profile "$DMESH_NIX_PROFILE" --all
    echo "Installed DMesh build dependencies in $DMESH_NIX_PROFILE"
    echo "Load with: . target/nix/profile/bin/dmesh-setenv"

    local sdk_link="${ANDROID_HOME:-${HOME:-}/opt/android-sdk}"
    if [ ! -d "$sdk_link/ndk" ]; then
        local sdk_out
        sdk_out="$("$(nix_cmd)" build --no-link --print-out-paths "path:$SCRIPT_DIR#dev-android-sdk")"
        mkdir -p "$(dirname "$sdk_link")"
        if [ -L "$sdk_link" ]; then
            rm -f "$sdk_link"
        fi
        ln -sfn "$sdk_out/android-sdk" "$sdk_link"
        echo "Linked Android SDK: $sdk_link -> $sdk_out/android-sdk"
    fi
}

detect_android_env() {
    load_nix_profile_env

    if [ -z "${ANDROID_HOME:-}" ]; then
        echo "ERROR: ANDROID_HOME is unset. Run scripts/build-android.sh deps, then source env.sh."
        exit 1
    fi

    if [ -z "${ANDROID_NDK_HOME:-}" ]; then
        local ndk_dir
        ndk_dir=$(find "$ANDROID_HOME/ndk" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -V | tail -1 || true)
        if [ -z "$ndk_dir" ]; then
            echo "ERROR: No Android NDK found under $ANDROID_HOME/ndk."
            echo "Run: dmesh-android-sdk"
            exit 1
        fi
        export ANDROID_NDK_HOME="$ndk_dir"
    fi

    export PATH="$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"
}

gradle() {
    "$SCRIPT_DIR/gradlew" --project-cache-dir="$GRADLE_USER_HOME/project-cache" "$@"
}

APP_DMESH_PKG="com.github.costinm.dmesh.lm"
APP_WEB_PKG="com.github.costinm.dmesh.web"
APP_CHAT_PKG="com.github.costinm.dmesh.chat"
ANDROID_EVIDENCE_STAMP="${DMESH_ANDROID_EVIDENCE_STAMP:-$(date -u +%Y%m%dT%H%M%SZ)}"

ensure_android_native_libs() {
    local build_type="${1:-release}"
    local force_rebuild="${DMESH_REBUILD_RUST:-0}"
    local dmesh_so="$SCRIPT_DIR/android/app-dmesh/src/main/jniLibs/${DMESH_ANDROID_ABIS:-arm64-v8a}/libdmesh.so"
    local dmeshui_so="$SCRIPT_DIR/android/app-chat/src/main/jniLibs/${DMESH_UI_ANDROID_ABIS:-arm64-v8a}/libdmeshui.so"

    if [ "$force_rebuild" = "1" ] || [ ! -f "$dmesh_so" ] || [ ! -f "$dmeshui_so" ]; then
        echo "=== Native libraries missing or rebuild requested; running scripts/build.sh android-libs $build_type ==="
        "$SCRIPT_DIR/scripts/build.sh" android-libs "$build_type"
    else
        echo "Reusing existing Rust native libraries (set DMESH_REBUILD_RUST=1 or run scripts/build.sh android-libs to rebuild):"
        echo "  $dmesh_so"
        echo "  $dmeshui_so"
    fi
}

DMESH_GRADLE_BUILD_DIR="${GRADLE_BUILD_DIR:-${CARGO_TARGET_DIR:-$SCRIPT_DIR/target}/android-build}"

build_apps() {
    local build_type="${1:-release}"
    local dmesh_task=":android:app-dmesh:assembleDebug"
    local web_task=":android:app-web:assembleDebug"
    local chat_task=":android:app-chat:assembleDebug"

    if [ "$build_type" = "release" ]; then
        dmesh_task=":android:app-dmesh:assembleRelease"
        web_task=":android:app-web:assembleRelease"
        chat_task=":android:app-chat:assembleRelease"
    elif [ "$build_type" != "debug" ]; then
        echo "Usage: $0 build [debug|release]"
        exit 1
    fi

    ensure_android_native_libs "$build_type"
    rm -rf \
        "$DMESH_GRADLE_BUILD_DIR/android/app-dmesh/outputs/apk/$build_type" \
        "$DMESH_GRADLE_BUILD_DIR/android/app-web/outputs/apk/$build_type" \
        "$DMESH_GRADLE_BUILD_DIR/android/app-chat/outputs/apk/$build_type" \
        "$SCRIPT_DIR/android/app-dmesh/build/outputs/apk/$build_type" \
        "$SCRIPT_DIR/android/app-web/build/outputs/apk/$build_type" \
        "$SCRIPT_DIR/android/app-chat/build/outputs/apk/$build_type" \
        "$SCRIPT_DIR/target/apk/$build_type"
    echo ""
    echo "=== Building Android APKs with Gradle ($build_type) ==="
    gradle "$dmesh_task" "$web_task" "$chat_task"
    stage_apks "$build_type"
}
stage_apks() {
    local build_type="${1:-release}"
    local out_dir="$SCRIPT_DIR/target/apk/$build_type"
    mkdir -p "$out_dir"

    find "$DMESH_GRADLE_BUILD_DIR" "$SCRIPT_DIR/android" \
        -path "*/outputs/apk/$build_type/*.apk" \
        -type f 2>/dev/null \
        -exec cp -f {} "$out_dir/" \;

    echo ""
    echo "Staged APKs in target/apk/$build_type:"
    find "$out_dir" -maxdepth 1 -type f -name '*.apk' -print \
        | sed 's#.*/#  #' \
        | sort
}

selected_android_devices() {
    # Physical includes USB and Wi-Fi ADB devices. The latter exercise Android
    # scheduling and background behavior differently, so they are first-class
    # validation targets. Use `usb` only for a cable-focused run.
    local selector="${DMESH_ANDROID_DEVICES:-physical}"
    local serial usb

    while read -r serial usb; do
        [ -n "$serial" ] || continue
        case "$selector" in
            all)
                printf '%s\n' "$serial"
                ;;
            physical)
                [[ "$serial" != emulator-* ]] && printf '%s\n' "$serial"
                ;;
            usb)
                [ "$usb" = "usb" ] && printf '%s\n' "$serial"
                ;;
            emulator)
                [[ "$serial" == emulator-* ]] && printf '%s\n' "$serial"
                ;;
            *)
                [[ ",$selector," == *",$serial,"* ]] && printf '%s\n' "$serial"
                ;;
        esac
    done < <(adb devices -l | awk 'NR > 1 && $2 == "device" { usb=""; for (i = 3; i <= NF; i++) if ($i ~ /^usb:/) usb="usb"; print $1, usb }')
    return 0
}

require_android_devices() {
    local devices
    devices="$(selected_android_devices)"
    if [ -z "$devices" ]; then
        echo "ERROR: no selected Android devices."
        echo "Connect a device, set DMESH_ANDROID_DEVICES=usb/all, or run '$0 emulator'."
        exit 1
    fi
    printf '%s\n' "$devices"
}

start_emulator() {
    local avd_name="${DMESH_AVD_NAME:-${ANDROID_AVD_NAME:-Medium_Desktop_2}}"
    local serial
    serial="$(selected_android_devices | head -1 || true)"
    if [ -n "$serial" ]; then
        echo "Reusing connected Android device/emulator: $serial"
        return
    fi

    if ! command -v emulator >/dev/null 2>&1; then
        echo "ERROR: emulator not found. Expected at $ANDROID_HOME/emulator."
        exit 1
    fi

    echo "=== Starting detached headless emulator: $avd_name ==="
    nohup setsid emulator \
        -avd "$avd_name" \
        -no-window \
        -no-audio \
        -no-boot-anim \
        -gpu swiftshader_indirect \
        -netdelay none \
        -no-snapshot-save \
        >"$SCRIPT_DIR/target/emulator.log" 2>&1 \
        </dev/null &
    local emulator_pid=$!
    disown || true

    sleep 2
    if ! kill -0 "$emulator_pid" >/dev/null 2>&1; then
        echo "ERROR: emulator failed to start for AVD '$avd_name'."
        echo "Available AVDs:"
        emulator -list-avds 2>/dev/null || true
        echo "See target/emulator.log"
        tail -40 "$SCRIPT_DIR/target/emulator.log" || true
        exit 1
    fi

    wait_for_emulator
}

wait_for_emulator() {
    local timeout="${DMESH_EMULATOR_TIMEOUT:-240}"
    local start
    start=$(date +%s)

    echo "=== Waiting for emulator boot ==="
    adb wait-for-device

    while true; do
        local booted
        booted="$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)"
        if [ "$booted" = "1" ]; then
            adb shell input keyevent 82 >/dev/null 2>&1 || true
            echo "Emulator booted"
            return
        fi
        if [ $(( $(date +%s) - start )) -gt "$timeout" ]; then
            echo "ERROR: emulator did not boot within ${timeout}s"
            echo "See target/emulator.log"
            exit 1
        fi
        sleep 2
    done
}

install_apps() {
    local build_type="${1:-release}"
    if [ "$build_type" != "debug" ] && [ "$build_type" != "release" ]; then
        echo "Usage: $0 install [release|debug]"
        exit 1
    fi

    local dmesh_apk="$SCRIPT_DIR/target/apk/$build_type/app-dmesh-$build_type.apk"
    local web_apk="$SCRIPT_DIR/target/apk/$build_type/app-web-$build_type.apk"
    local chat_apk="$SCRIPT_DIR/target/apk/$build_type/app-chat-$build_type.apk"

    local serial index=0 failures=0
    local -a devices
    build_apps "$build_type"
    mapfile -t devices < <(require_android_devices)
    for serial in "${devices[@]}"; do
        if ! install_apps_on_device "$serial" "$dmesh_apk" "$web_apk" "$chat_apk"; then
            echo "ERROR: [$serial] install failed; continuing with remaining devices." >&2
            failures=1
            continue
        fi
        if ! setup_device "$serial"; then
            echo "ERROR: [$serial] service/NAN setup failed; continuing with remaining devices." >&2
            failures=1
            continue
        fi
        if ! create_host_forwards_for_device "$serial" "$index"; then
            echo "ERROR: [$serial] host-forward setup failed; continuing with remaining devices." >&2
            failures=1
            continue
        fi
        request_usb_permission "$serial" "$(( ${DMESH_FORWARD_HTTP_BASE:-18480} + index ))"
        index=$((index + 1))
    done
    return "$failures"
}

install_all_apps() {
    local build_type="${1:-release}"
    local dmesh_apk="$SCRIPT_DIR/target/apk/$build_type/app-dmesh-$build_type.apk"
    local web_apk="$SCRIPT_DIR/target/apk/$build_type/app-web-$build_type.apk"
    local chat_apk="$SCRIPT_DIR/target/apk/$build_type/app-chat-$build_type.apk"
    local serial index=0 failures=0
    local -a devices

    build_apps "$build_type"
    mapfile -t devices < <(require_android_devices)
    for serial in "${devices[@]}"; do
        if [ "${DMESH_CONFIRM_UNINSTALL:-0}" == "1" ]; then
            uninstall_apps_on_device "$serial"
        fi
        if ! install_apps_on_device "$serial" "$dmesh_apk" "$web_apk" "$chat_apk"; then
            echo "ERROR: [$serial] install failed; continuing with remaining devices." >&2
            failures=1
            continue
        fi
        if ! setup_device "$serial"; then
            echo "ERROR: [$serial] service/NAN setup failed; continuing with remaining devices." >&2
            failures=1
            continue
        fi
        if ! create_host_forwards_for_device "$serial" "$index"; then
            echo "ERROR: [$serial] host-forward setup failed; continuing with remaining devices." >&2
            failures=1
            continue
        fi
        request_usb_permission "$serial" "$(( ${DMESH_FORWARD_HTTP_BASE:-18480} + index ))"
        index=$((index + 1))
    done
    return "$failures"
}

grant_app_permissions() {
    local serial="$1"
    local pkg="$2"

    echo "=== Granting runtime permissions for $pkg where possible ==="
    adb -s "$serial" shell pm grant "$pkg" android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true
    adb -s "$serial" shell pm grant "$pkg" android.permission.ACCESS_FINE_LOCATION >/dev/null 2>&1 || true
    adb -s "$serial" shell pm grant "$pkg" android.permission.ACCESS_COARSE_LOCATION >/dev/null 2>&1 || true
    adb -s "$serial" shell pm grant "$pkg" android.permission.NEARBY_WIFI_DEVICES >/dev/null 2>&1 || true
    adb -s "$serial" shell pm grant "$pkg" android.permission.BLUETOOTH_CONNECT >/dev/null 2>&1 || true
    adb -s "$serial" shell pm grant "$pkg" android.permission.BLUETOOTH_SCAN >/dev/null 2>&1 || true
    adb -s "$serial" shell pm grant "$pkg" android.permission.BLUETOOTH_ADVERTISE >/dev/null 2>&1 || true

    # ACTIVATE_VPN is an app-op on many emulator images rather than a runtime
    # permission. Ignore failures so the instrumentation can report unsupported
    # images with the actual VpnService.prepare state.
    adb -s "$serial" shell appops set "$pkg" ACTIVATE_VPN allow >/dev/null 2>&1 || true
    adb -s "$serial" shell cmd appops set "$pkg" ACTIVATE_VPN allow >/dev/null 2>&1 || true
}

install_apps_on_device() {
    local serial="$1"
    local dmesh_apk="$2"
    local web_apk="$3"
    local chat_apk="$4"
    echo "=== [$serial] Installing app-dmesh/app-web/app-chat ==="
    # ADB installs may block forever after a USB transport reset.  Bound the
    # operation so install-all can continue with other USB or Wi-Fi devices.
    local install_timeout="${DMESH_ADB_INSTALL_TIMEOUT:-120}"
    timeout "$install_timeout" adb -s "$serial" install -r "$dmesh_apk"
    timeout "$install_timeout" adb -s "$serial" install -r "$web_apk"
    timeout "$install_timeout" adb -s "$serial" install -r "$chat_apk"
}

uninstall_apps_on_device() {
    local serial="$1"
    local pkg
    echo "=== [$serial] Removing existing DMesh packages and their app data ==="
    for pkg in "$APP_DMESH_PKG" "$APP_WEB_PKG" "$APP_CHAT_PKG"; do
        adb -s "$serial" uninstall "$pkg" >/dev/null 2>&1 || true
    done
}

setup_device() {
    local serial="$1"
    local deadline=$((SECONDS + ${DMESH_SERVICE_START_TIMEOUT:-15}))
    grant_app_permissions "$serial" "$APP_DMESH_PKG"
    adb -s "$serial" shell am start-foreground-service -n "$APP_DMESH_PKG/.DMService" >/dev/null || \
        adb -s "$serial" shell am startservice -n "$APP_DMESH_PKG/.DMService" >/dev/null
    while ! adb -s "$serial" shell dumpsys activity services "$APP_DMESH_PKG/.DMService" \
        | grep -q 'isForeground=true'; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "ERROR: [$serial] app-dmesh did not enter the foreground service state."
            adb -s "$serial" shell dumpsys activity services "$APP_DMESH_PKG/.DMService" | head -60 || true
            return 1
        fi
        sleep 1
    done
    echo "=== [$serial] app-dmesh service status ==="
    adb -s "$serial" shell dumpsys activity services "$APP_DMESH_PKG/.DMService" \
        | grep -E 'app=|startForegroundCount=|isForeground=|foregroundId=' || true
    configure_nan_role "$serial"
    capture_android_evidence "$serial" "post-start"
}

android_mesh_command() {
    local serial="$1"
    shift
    local port status
    port="$(adb -s "$serial" forward tcp:0 tcp:18480)" || return 1
    if timeout "${DMESH_ADB_COMMAND_TIMEOUT:-30}" dmesh-cli "http://127.0.0.1:$port" "$@"; then
        status=0
    else
        status=$?
    fi
    adb -s "$serial" forward --remove "tcp:$port" >/dev/null || true
    return "$status"
}

nan_role_for_device() {
    printf '%s\n' "${DMESH_NAN_ROLE:-both}"
}

configure_nan_role() {
    local serial="$1"
    local role
    role="$(nan_role_for_device "$serial")"
    if [ "$role" != both ]; then
        echo "ERROR: [$serial] legacy NAN role '$role' has no shared transport.set equivalent" >&2
        return 1
    fi
    echo "=== [$serial] NAN transport profile ==="
    local attempt
    for attempt in 1 2 3 4 5; do
        if android_mesh_command "$serial" transport.set --mode=6 >/dev/null; then
            return 0
        fi
        sleep 1
    done
    return 1
}

capture_android_evidence() {
    local serial="$1"
    local label="${2:-snapshot}"
    local safe_serial="${serial//[^A-Za-z0-9_.-]/_}"
    local out_dir="${DMESH_ANDROID_EVIDENCE_DIR:-$SCRIPT_DIR/target/android-evidence/$ANDROID_EVIDENCE_STAMP}/$safe_serial"
    mkdir -p "$out_dir"

    adb -s "$serial" shell dumpsys activity services "$APP_DMESH_PKG/.DMService" \
        >"$out_dir/$label-service.txt" 2>&1 || true
    # Android versions spell this service differently. Keep both raw outputs;
    # empty/unsupported output is evidence too and does not hide the other.
    adb -s "$serial" shell dumpsys wifiaware >"$out_dir/$label-wifiaware.txt" 2>&1 || true
    adb -s "$serial" shell dumpsys wifi aware >"$out_dir/$label-wifi-aware.txt" 2>&1 || true
    adb -s "$serial" shell dumpsys deviceidle >"$out_dir/$label-deviceidle.txt" 2>&1 || true
    adb -s "$serial" shell dumpsys package "$APP_DMESH_PKG" >"$out_dir/$label-package.txt" 2>&1 || true
    android_mesh_command "$serial" radio.history --limit=240 --since_ms=0 --keys=nan,ble \
        >"$out_dir/$label-nan-history.txt" 2>&1 || true
    android_mesh_command "$serial" wifi.status \
        >"$out_dir/$label-nan-status-command.txt" 2>&1 || true
    cat >"$out_dir/$label-meta.env" <<EOF
DMESH_ADB_SERIAL=$serial
DMESH_NAN_ROLE=$(nan_role_for_device "$serial")
DMESH_EVIDENCE_TIMESTAMP=$ANDROID_EVIDENCE_STAMP
EOF
    echo "Saved Android NAN evidence: $out_dir"
}

create_host_forwards_for_device() {
    local serial="$1"
    local index="$2"
    local ssh_port=$(( ${DMESH_FORWARD_SSH_BASE:-11522} + index ))
    local http_port=$(( ${DMESH_FORWARD_HTTP_BASE:-18480} + index ))
    local lmesh_port=$(( ${DMESH_FORWARD_LMESH_BASE:-11622} + index ))
    local app_files="/data/user/0/$APP_DMESH_PKG/files"
    local lmesh_socket="$app_files/run/mesh/lmesh/mesh.sock"
    local env_dir="$SCRIPT_DIR/target/android-forwards"
    local socket_state="not-listening"

    mkdir -p "$env_dir"
    adb -s "$serial" forward --remove "tcp:$ssh_port" >/dev/null 2>&1 || true
    adb -s "$serial" forward --remove "tcp:$http_port" >/dev/null 2>&1 || true
    adb -s "$serial" forward --remove "tcp:$lmesh_port" >/dev/null 2>&1 || true
    adb -s "$serial" forward "tcp:$ssh_port" "tcp:${DMESH_DEVICE_SSH_PORT:-15022}"
    adb -s "$serial" forward "tcp:$http_port" "tcp:${DMESH_DEVICE_HTTP_PORT:-18480}"

    # Android's app-private UDS cannot be assumed to exist: app-dmesh currently
    # reaches lmesh through the generic proxy bridge. Keep this canonical path
    # stable for the future Binder-FD/UDS owner and expose it when a listener is
    # actually present.
    if adb -s "$serial" shell run-as "$APP_DMESH_PKG" test -S "files/run/mesh/lmesh/mesh.sock"; then
        if adb -s "$serial" forward "tcp:$lmesh_port" "localfilesystem:$lmesh_socket"; then
            socket_state="forwarded"
        else
            socket_state="present-but-adb-forward-failed"
        fi
    fi

    cat >"$env_dir/$serial.env" <<EOF
# Generated by scripts/build-android.sh forwards/install/install-all.
DMESH_ADB_SERIAL=$serial
DMESH_HOST_SSH_PORT=$ssh_port
DMESH_HOST_HTTP_PORT=$http_port
DMESH_HOST_LMESH_PORT=$lmesh_port
DMESH_DEVICE_LMESH_SOCKET=$lmesh_socket
DMESH_LMESH_SOCKET_STATE=$socket_state
EOF
    echo "=== [$serial] host forwards ==="
    adb -s "$serial" forward --list | grep "$serial" || true
    echo "Saved $env_dir/$serial.env"
}

request_usb_permission() {
    local serial="$1"
    local http_port="$2"
    local base="http://127.0.0.1:${http_port}/_m/mesh/services/usb/call"
    local devices status

    devices="$(curl -sS --max-time 5 -X POST "${base}/usb.devices" \
        -H 'content-type: application/json' \
        -d '{"id":1}' 2>/dev/null || true)"
    if ! printf '%s' "$devices" | grep -q '"vendor_id":12346'; then
        return 0
    fi

    status="$(curl -sS --max-time 5 -X POST "${base}/usb.status" \
        -H 'content-type: application/json' \
        -d '{"id":2}' 2>/dev/null || true)"
    if printf '%s' "$status" | grep -q '"connected":true'; then
        echo "=== [$serial] USB device already connected ==="
        return 0
    fi

    if printf '%s' "$status" | grep -q '"state":"permission_pending"'; then
        echo "=== [$serial] USB permission is pending; approve it on the device ==="
    else
        echo "=== [$serial] Requesting USB permission for the Espressif device ==="
        curl -sS --max-time 10 -X POST "${base}/usb.open" \
            -H 'content-type: application/json' \
            -d '{"id":3,"auto":true}' >/dev/null 2>&1 || true
    fi

    local deadline=$((SECONDS + ${DMESH_USB_PERMISSION_TIMEOUT:-30}))
    while [ "$SECONDS" -lt "$deadline" ]; do
        status="$(curl -sS --max-time 5 -X POST "${base}/usb.status" \
            -H 'content-type: application/json' \
            -d '{"id":4}' 2>/dev/null || true)"
        if printf '%s' "$status" | grep -q '"connected":true'; then
            echo "=== [$serial] USB device connected ==="
            return 0
        fi
        if printf '%s' "$status" | grep -Eq '"state":"(rejected|error|failed)"'; then
            echo "WARNING: [$serial] USB open failed: $status" >&2
            return 0
        fi
        sleep 1
    done

    echo "WARNING: [$serial] USB permission was not approved within ${DMESH_USB_PERMISSION_TIMEOUT:-30}s." >&2
    return 0
}

create_host_forwards() {
    local serial index=0
    local -a devices
    mapfile -t devices < <(require_android_devices)
    for serial in "${devices[@]}"; do
        create_host_forwards_for_device "$serial" "$index"
        index=$((index + 1))
    done
}

capture_all_android_evidence() {
    local serial
    local -a devices
    mapfile -t devices < <(require_android_devices)
    for serial in "${devices[@]}"; do
        [ -n "$serial" ] || continue
        capture_android_evidence "$serial" "manual"
    done
}

configure_all_nan_roles() {
    local serial failures=0
    local -a devices
    mapfile -t devices < <(require_android_devices)
    for serial in "${devices[@]}"; do
        [ -n "$serial" ] || continue
        if ! configure_nan_role "$serial"; then
            echo "ERROR: [$serial] NAN role control timed out or failed." >&2
            capture_android_evidence "$serial" "role-control-failed"
            failures=1
            continue
        fi
        capture_android_evidence "$serial" "post-role"
    done
    return "$failures"
}

reset_all_nan_sessions() {
    local serial failures=0
    local -a devices
    mapfile -t devices < <(require_android_devices)
    for serial in "${devices[@]}"; do
        echo "=== [$serial] restarting NAN attachment and discovery sessions ==="
        if ! android_mesh_command "$serial" transport.set --mode=5 >/dev/null; then
            echo "ERROR: [$serial] NAN stop failed." >&2
            failures=1
            continue
        fi
        sleep "${DMESH_NAN_RESTART_SETTLE_SEC:-2}"
        if ! configure_nan_role "$serial"; then
            echo "ERROR: [$serial] NAN restart failed." >&2
            failures=1
            continue
        fi
        capture_android_evidence "$serial" "nan-reset"
    done
    return "$failures"
}

stop_all_nan_sessions() {
    local serial failures=0
    local -a devices
    mapfile -t devices < <(require_android_devices)
    for serial in "${devices[@]}"; do
        echo "=== [$serial] stopping NAN attachment and discovery sessions ==="
        if ! android_mesh_command "$serial" transport.set --mode=5 >/dev/null; then
            echo "ERROR: [$serial] NAN stop failed." >&2
            failures=1
            continue
        fi
        capture_android_evidence "$serial" "nan-stop"
    done
    return "$failures"
}

prepare_connected_devices() {
    local dmesh_apk="$SCRIPT_DIR/target/apk/debug/app-dmesh-debug.apk"
    local web_apk="$SCRIPT_DIR/target/apk/debug/app-web-debug.apk"
    local chat_apk="$SCRIPT_DIR/target/apk/debug/app-chat-debug.apk"
    local serial
    local -a devices
    mapfile -t devices < <(require_android_devices)
    for serial in "${devices[@]}"; do
        install_apps_on_device "$serial" "$dmesh_apk" "$web_apk" "$chat_apk"
        setup_device "$serial"
    done
}

run_tests() {
    build_apps debug
    echo "=== Running JVM tests ==="
    gradle testDebugUnitTest

    if [ "${DMESH_SKIP_ANDROID_TESTS:-0}" = "1" ]; then
        return
    fi

    prepare_connected_devices
    local serial
    while read -r serial; do
        echo "=== [$serial] Running connected Android tests ==="
        ANDROID_SERIAL="$serial" gradle connectedDebugAndroidTest
    done < <(require_android_devices)
}

run_native_health() {
    build_apps debug
    prepare_connected_devices
    local serial
    while read -r serial; do
        echo "=== [$serial] Running app-dmesh native JNI health test ==="
        ANDROID_SERIAL="$serial" gradle :android:app-dmesh:connectedDebugAndroidTest \
            -Pandroid.testInstrumentationRunnerArguments.class=com.github.costinm.lm.NativeInstrumentedTest
    done < <(require_android_devices)
}

run_ssh_forward_smoke() {
    build_apps debug
    prepare_connected_devices
    local serial index=0
    while read -r serial; do
        echo "=== [$serial] Checking adb forward to app-dmesh Rust SSH port ==="
        DMESH_ADB_SERIAL="$serial" DMESH_HOST_SSH_PORT="$((11522 + index))" \
            "$SCRIPT_DIR/scripts/test_emulator_ssh_forward.sh"
        index=$((index + 1))
    done < <(require_android_devices)
}

run_ssh_jsonl_smoke() {
    build_apps debug
    prepare_connected_devices
    local serial index=0
    while read -r serial; do
        echo "=== [$serial] Checking SSH JSONL MsgMux bridge ==="
        DMESH_ADB_SERIAL="$serial" DMESH_HOST_SSH_PORT="$((11522 + index))" \
            "$SCRIPT_DIR/scripts/test_emulator_ssh_jsonl.sh"
        index=$((index + 1))
    done < <(require_android_devices)
}

open_web_admin() {
    start_emulator
    adb shell am start \
        -n com.github.costinm.dmesh.web/.WebActivity \
        -a com.github.costinm.dmesh.web.OPEN \
        --es url http://127.0.0.1:18480/_m/adm
}

usage() {
    cat <<EOF
Usage: $0 [command] [release|debug]

Commands:
  deps                    Install Nix build dependencies into target/nix/profile.
  build [release|debug]   Build Android APKs with Gradle (reuses existing .so native libs). Default: build release.
  emulator                Start a headless emulator and wait for boot.
  install [release|debug] Build and install all apps on selected physical devices (default: release).
  install-all [release|debug] Remove old DMesh apps, install all apps, and set permissions (default: release).
  forwards                Create and record SSH/HTTP/lmesh host forwards for selected devices.
  nan-configure           Apply the selected NAN discovery role to each selected device.
  nan-evidence            Save per-device NAN history and dumpsys snapshots.
  nan-reset               Restart selected NAN sessions, apply their configured roles, and save evidence.
  nan-stop                Stop selected NAN sessions and save evidence; use nan-reset to restore.
  test                    Build and run JVM tests plus connected Android tests.
  native-health           Run the app-dmesh JNI health test on selected devices.
  ssh-forward-smoke       Build/install app-dmesh and verify every selected adb SSH forward.
  ssh-jsonl-smoke         Verify JSONL MsgMux command stream over SSH.
  open-web-admin          Open app-web on the localhost ssh-mesh admin URL.

Environment:
  DMESH_REBUILD_RUST=1    Force rebuilding Rust native libraries before Gradle packaging.
  DMESH_NIX_PROFILE       Nix profile path. Default: target/nix/profile.
  DMESH_ANDROID_ABIS      ABIs for libdmesh.so. Default: arm64-v8a.
  DMESH_UI_ANDROID_ABIS   ABIs for libdmeshui.so. Default: arm64-v8a.
  DMESH_UI_APPS           Apps receiving libdmeshui.so. Default: app-chat.
  DMESH_STRIP_ANDROID_LIBS=0 disables native library stripping. Default: 1 for release APKs, 0 for debug APKs.
  DMESH_AVD_NAME          AVD name for emulator startup. Default: Medium_Desktop_2.
  DMESH_ANDROID_DEVICES   physical (default: USB + Wi-Fi), usb, all, emulator, or comma-separated adb serials.
  DMESH_CONFIRM_UNINSTALL Set to 1 to allow install-all to remove existing app data.
  DMESH_SERVICE_START_TIMEOUT Foreground-service startup timeout in seconds. Default: 15.
  DMESH_ADB_INSTALL_TIMEOUT Per-APK adb install timeout in seconds. Default: 120.
  DMESH_ADB_COMMAND_TIMEOUT Forwarded mesh command timeout in seconds. Default: 30.
  DMESH_USB_PERMISSION_TIMEOUT USB permission approval timeout in seconds. Default: 30.
  DMESH_NAN_ROLE          Only the shared both profile is supported.
  DMESH_NAN_RESTART_SETTLE_SEC NAN stop-to-restart delay. Default: 2.
  DMESH_ANDROID_EVIDENCE_DIR Evidence base directory. Default: target/android-evidence/<UTC timestamp>.
  DMESH_EMULATOR_TIMEOUT Boot timeout in seconds. Default: 240.
  DMESH_HOST_SSH_PORT     Host port for ssh-forward-smoke. Default: 11522.
  DMESH_DEVICE_SSH_PORT   Device port for app-dmesh Rust SSH. Default: 15022.
  DMESH_FORWARD_SSH_BASE  Base SSH host port for forwards. Default: 11522.
  DMESH_FORWARD_HTTP_BASE Base HTTP host port for forwards. Default: 18480.
  DMESH_FORWARD_LMESH_BASE Base lmesh UDS host port. Default: 11622.
  DMESH_SKIP_ANDROID_TESTS=1 skips connected Android tests.
EOF
}

main() {
    local cmd="${1:-build}"
    case "$cmd" in
        deps)
            install_nix_deps
            ;;
        build)
            detect_android_env
            build_apps "${2:-release}"
            ;;
        debug|release)
            detect_android_env
            build_apps "$cmd"
            ;;
        emulator)
            detect_android_env
            start_emulator
            ;;
        install)
            detect_android_env
            install_apps "${2:-release}"
            ;;
        install-all)
            detect_android_env
            install_all_apps "${2:-release}"
            ;;
        forwards)
            detect_android_env
            create_host_forwards
            ;;
        nan-configure)
            detect_android_env
            configure_all_nan_roles
            ;;
        nan-evidence)
            detect_android_env
            capture_all_android_evidence
            ;;
        nan-reset)
            detect_android_env
            reset_all_nan_sessions
            ;;
        nan-stop)
            detect_android_env
            stop_all_nan_sessions
            ;;
        test)
            detect_android_env
            run_tests
            ;;
        native-health)
            detect_android_env
            run_native_health
            ;;
        ssh-forward-smoke)
            detect_android_env
            run_ssh_forward_smoke
            ;;
        ssh-jsonl-smoke)
            detect_android_env
            run_ssh_jsonl_smoke
            ;;
        open-web-admin)
            detect_android_env
            open_web_admin
            ;;
        help|-h|--help)
            usage
            ;;
        *)
            usage
            exit 1
            ;;
    esac
}

main "$@"
