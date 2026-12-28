{
  description = "Standalone Android and radio diagnostic development environments for DMesh";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs {
            inherit system;
            config = {
              android_sdk.accept_license = true;
              allowUnfree = true;
            };
          };

          android = pkgs.androidenv.composeAndroidPackages {
            platformVersions = [ ];
            buildToolsVersions = [ ];
            includeNDK = false;
            includeEmulator = false;
            includeSources = false;
            includeSystemImages = false;
          };

          androidSdk = android.androidsdk;
          androidHome = "${androidSdk}/libexec/android-sdk";

          sdkPackages = [
            "platform-tools"
            "platforms;android-36"
            "platforms;android-36.1"
            "build-tools;36.0.0"
            "ndk;29.0.14206865"
            "emulator"
          ];

          findSdkmanager = ''
            "$(find "${androidHome}/cmdline-tools" -path '*/bin/sdkmanager' -type f | sort -V | tail -n 1)"
          '';

          # `pkgs.jdk17`'s top-level bin is itself a symlink into lib/openjdk,
          # which symlinkJoin silently drops when another path already owns
          # bin/. Give the JDK a real bin/ directory so `java` lands in android-dev.
          jdk17-bin = pkgs.runCommand "dmesh-jdk17-bin" { } ''
            mkdir -p "$out/bin"
            for tool in ${pkgs.jdk17}/bin/*; do
              ln -s "$tool" "$out/bin/$(basename "$tool")"
            done
          '';

          devAndroidSdk = pkgs.runCommand "dmesh-dev-android-sdk" {
            nativeBuildInputs = [
              pkgs.jdk17
              pkgs.findutils
              pkgs.unzip
              pkgs.which
              pkgs.cacert
            ];
            meta.license = pkgs.lib.licenses.unfreeRedistributable;
            outputHashMode = "recursive";
            outputHashAlgo = "sha256";
            outputHash = "sha256-62jxFQ9/TUGi3lp/0BdniJxF2/LnMCEyxGVGafxGHAs=";
          } ''
            export HOME="$TMPDIR"
            export ANDROID_USER_HOME="$TMPDIR/.android"
            sdkmanager=${findSdkmanager}
            yes | "$sdkmanager" --sdk_root="$out/android-sdk" --licenses >/dev/null || true
            "$sdkmanager" --sdk_root="$out/android-sdk" ${
              pkgs.lib.concatStringsSep " " (map pkgs.lib.escapeShellArg sdkPackages)
            }
          '';

          androidSdkPkg = pkgs.runCommand "dmesh-android-sdk-env" { } ''
            mkdir -p "$out"
            for entry in ${devAndroidSdk}/android-sdk/*; do
              ln -s "$entry" "$out/$(basename "$entry")"
            done
          '';

          android-dev = pkgs.symlinkJoin {
            name = "android-dev";
            paths = [
              androidSdk
              jdk17-bin
              pkgs.gradle
              pkgs.cargo-ndk
              pkgs.unzip
              pkgs.zip
            ];
            postBuild = ''
              ln -s ${devAndroidSdk}/android-sdk "$out/android-sdk"
              ln -s ${pkgs.jdk17.home} "$out/jdk"
              cat > "$out/bin/activate" <<'EOF'
# Source this file (do not execute): . <devenv>/bin/activate
if [ -n "''${BASH_SOURCE:-}" ]; then
    _devenv_self="''${BASH_SOURCE[0]}"
elif [ -n "''${ZSH_VERSION:-}" ]; then
    _devenv_self="''${(%):-%x}"
else
    _devenv_self="$0"
fi
_devenv_dir="$(cd "$(dirname "$_devenv_self")" && pwd)"
case "$_devenv_dir" in
    */bin) _devenv_root="''${_devenv_dir%/bin}" ;;
    *) _devenv_root="$_devenv_dir" ;;
esac
_devenv_cache="''${XDG_CACHE_HOME:-''${HOME:-/tmp}/.cache}"

if [ -z "''${_DEVENV_OLD_PATH+x}" ]; then
    _DEVENV_OLD_PATH="''${PATH:-}"
fi
_DEVENV_SET_VARS="''${_DEVENV_SET_VARS:-}"

_devenv_set_default() {
    eval "[ -n \"\''${$1+x}\" ]" && return 0
    export "$1=$2"
    _DEVENV_SET_VARS="''${_DEVENV_SET_VARS:+''${_DEVENV_SET_VARS} }$1"
}
_devenv_set() {
    export "$1=$2"
    case " ''${_DEVENV_SET_VARS:-} " in
        *" $1 "*) ;;
        *) _DEVENV_SET_VARS="''${_DEVENV_SET_VARS:+''${_DEVENV_SET_VARS} }$1" ;;
    esac
}
_devenv_path_prepend() {
    [ -d "$1" ] || return 0
    local _old="''${PATH:-}" _new="" _part _ifs="$IFS"
    IFS=:
    for _part in $_old; do
        [ -n "$_part" ] || continue
        [ "$_part" = "$1" ] && continue
        _new="''${_new:+''${_new}:}$_part"
    done
    IFS="$_ifs"
    export PATH="$1''${_new:+:''${_new}}"
}

_devenv_set ANDROID_DEV "$_devenv_root"
case "$_devenv_root" in
    /opt/*) _devenv_set_default OPT /opt ;;
    *) _devenv_set_default OPT "''${HOME:-}/opt" ;;
esac
_devenv_set ANDROID_HOME "$_devenv_root/android-sdk"
_devenv_set ANDROID_SDK_ROOT "$ANDROID_HOME"
if [ -d "$ANDROID_HOME/ndk" ]; then
    _ndk=""
    for _d in "$ANDROID_HOME/ndk"/*; do
        [ -d "$_d" ] && _ndk="$_d"
    done
    [ -n "$_ndk" ] && _devenv_set ANDROID_NDK_HOME "$_ndk"
    unset _ndk _d
fi
_devenv_set JAVA_HOME "$_devenv_root/jdk"
_devenv_set_default GRADLE_USER_HOME "$_devenv_cache/gradle"

for _ct in "$_devenv_root"/libexec/android-sdk/cmdline-tools/*/bin; do
    [ -d "$_ct" ] && _devenv_path_prepend "$_ct"
done
_devenv_path_prepend "$_devenv_root/bin"
_devenv_path_prepend "$JAVA_HOME/bin"
_devenv_path_prepend "$ANDROID_HOME/platform-tools"
_devenv_path_prepend "$ANDROID_HOME/emulator"

case ":''${DEVENV_ACTIVE:-}:" in
    *:android-dev:*) ;;
    *) DEVENV_ACTIVE="''${DEVENV_ACTIVE:+''${DEVENV_ACTIVE}:}android-dev" ;;
esac
export DEVENV_ACTIVE

deactivate() {
    if [ -n "''${_DEVENV_OLD_PATH+x}" ]; then
        export PATH="$_DEVENV_OLD_PATH"
        unset _DEVENV_OLD_PATH
    fi
    local _v
    for _v in ''${_DEVENV_SET_VARS:-} RUST_DEV ANDROID_DEV ESP_DEV WASM_DEV SIM_DEV GPU_DEV INITOS_DEV RADIO_DEV PYTHON_TOOLS_DEV; do
        unset "$_v" 2>/dev/null || true
    done
    unset _DEVENV_SET_VARS DEVENV_ACTIVE
    hash -r 2>/dev/null || true
    unset -f deactivate
}

hash -r 2>/dev/null || true
unset _devenv_self _devenv_dir _devenv_root _devenv_cache _ct
unset -f _devenv_set_default _devenv_set _devenv_path_prepend
EOF
              chmod 0644 "$out/bin/activate"
              ln -s bin/activate "$out/activate"
            '';
          };

          radio-dev = pkgs.symlinkJoin {
            name = "radio-dev";
            paths = [
              pkgs.iw
              pkgs.tshark
              pkgs.bluez
              pkgs.socat
              pkgs.jq
              pkgs.ripgrep
              pkgs.openssh
              (pkgs.lib.hiPrio pkgs.time)
            ];
            postBuild = ''
              cat > "$out/bin/activate" <<'EOF'
# Source this file (do not execute): . <devenv>/bin/activate
if [ -n "''${BASH_SOURCE:-}" ]; then
    _devenv_self="''${BASH_SOURCE[0]}"
elif [ -n "''${ZSH_VERSION:-}" ]; then
    _devenv_self="''${(%):-%x}"
else
    _devenv_self="$0"
fi
_devenv_dir="$(cd "$(dirname "$_devenv_self")" && pwd)"
case "$_devenv_dir" in
    */bin) _devenv_root="''${_devenv_dir%/bin}" ;;
    *) _devenv_root="$_devenv_dir" ;;
esac

if [ -z "''${_DEVENV_OLD_PATH+x}" ]; then
    _DEVENV_OLD_PATH="''${PATH:-}"
fi
_DEVENV_SET_VARS="''${_DEVENV_SET_VARS:-}"

_devenv_set() {
    export "$1=$2"
    case " ''${_DEVENV_SET_VARS:-} " in
        *" $1 "*) ;;
        *) _DEVENV_SET_VARS="''${_DEVENV_SET_VARS:+''${_DEVENV_SET_VARS} }$1" ;;
    esac
}
_devenv_path_prepend() {
    [ -d "$1" ] || return 0
    local _old="''${PATH:-}" _new="" _part _ifs="$IFS"
    IFS=:
    for _part in $_old; do
        [ -n "$_part" ] || continue
        [ "$_part" = "$1" ] && continue
        _new="''${_new:+''${_new}:}$_part"
    done
    IFS="$_ifs"
    export PATH="$1''${_new:+:''${_new}}"
}

_devenv_set RADIO_DEV "$_devenv_root"
_devenv_path_prepend "$_devenv_root/bin"

case ":''${DEVENV_ACTIVE:-}:" in
    *:radio-dev:*) ;;
    *) DEVENV_ACTIVE="''${DEVENV_ACTIVE:+''${DEVENV_ACTIVE}:}radio-dev" ;;
esac
export DEVENV_ACTIVE

deactivate() {
    if [ -n "''${_DEVENV_OLD_PATH+x}" ]; then
        export PATH="$_DEVENV_OLD_PATH"
        unset _DEVENV_OLD_PATH
    fi
    local _v
    for _v in ''${_DEVENV_SET_VARS:-} RUST_DEV ANDROID_DEV ESP_DEV WASM_DEV SIM_DEV GPU_DEV INITOS_DEV RADIO_DEV PYTHON_TOOLS_DEV; do
        unset "$_v" 2>/dev/null || true
    done
    unset _DEVENV_SET_VARS DEVENV_ACTIVE
    hash -r 2>/dev/null || true
    unset -f deactivate
}

hash -r 2>/dev/null || true
unset _devenv_self _devenv_dir _devenv_root
unset -f _devenv_set _devenv_path_prepend
EOF
              chmod 0644 "$out/bin/activate"
              ln -s bin/activate "$out/activate"
            '';
          };
        in
        {
          default = android-dev;
          inherit android-dev radio-dev;
          android-sdk = androidSdkPkg;
          dev-android-sdk = devAndroidSdk;
        }
      );
    };
}
