{
  description = "DMesh device-mesh, Android, and MUSL build dependencies";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forAllSystems (
        system:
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

          # Static musl wpa_supplicant + wpa_cli for lmesh and minimal mesh
          # systems (no glibc/nix loader, no D-Bus/PC/SC/readline). Enables the
          # nl80211, AP, and P2P control surfaces used by lmesh (NAN/NOW is
          # handled directly by lmesh).
          wpa-supplicant-nan = (pkgs.pkgsStatic.wpa_supplicant.override {
            dbusSupport = false;
            withPcsclite = false;
            withReadline = false;
          }).overrideAttrs (old: {
            pname = "wpa-supplicant-nan";
            extraConfig = (old.extraConfig or "") + ''

              CONFIG_CTRL_IFACE=y
              CONFIG_DRIVER_NL80211=y
              CONFIG_LIBNL32=y
              CONFIG_AP=y
              CONFIG_P2P=y
            '';
          });

          dmeshSetenv = pkgs.writeShellScriptBin "dmesh-setenv" ''
            _dmesh_repo="''${DMESH_REPO:-$PWD}"
            _dmesh_dev="''${DMESH_DEV:-''${HOME:-/tmp}/opt/dmesh-dev}"
            _dmesh_sdk="''${DMESH_ANDROID_SDK:-}"
            if [ -z "$_dmesh_sdk" ] && [ -d "''${HOME:-}/opt/android-sdk/platforms" ]; then
              _dmesh_sdk="''${HOME}/opt/android-sdk"
            elif [ -z "$_dmesh_sdk" ] && [ -d "$_dmesh_dev/android-sdk/platforms" ]; then
              _dmesh_sdk="$_dmesh_dev/android-sdk"
            fi
            _dmesh_sdk="''${_dmesh_sdk:-$_dmesh_repo/target/android-sdk}"

            if [ -d "$_dmesh_sdk/platforms" ]; then
              export ANDROID_HOME="$_dmesh_sdk"
            else
              export ANDROID_HOME="${androidHome}"
            fi
            export ANDROID_SDK_ROOT="$ANDROID_HOME"
            export JAVA_HOME="${pkgs.jdk17.home}"
            _dmesh_sdkmanager="$(find "${androidHome}/cmdline-tools" -path '*/bin/sdkmanager' -type f | sort -V | tail -n 1)"
            _dmesh_cmdline_bin="$(dirname "$_dmesh_sdkmanager")"
            if [ -d "$ANDROID_HOME/ndk" ]; then
              export ANDROID_NDK_HOME="$(find "$ANDROID_HOME/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
            fi

            if [ -n "''${BASH_SOURCE:-}" ]; then
              _dmesh_profile_bin="$(cd "$(dirname "''${BASH_SOURCE[0]}")" && pwd)"
            else
              _dmesh_profile_bin="$(cd "$(dirname "$0")" && pwd)"
            fi

            export PATH="$_dmesh_profile_bin:$JAVA_HOME/bin:$_dmesh_sdk/platform-tools:$_dmesh_sdk/emulator:$_dmesh_cmdline_bin:${androidHome}/platform-tools:$PATH"
          '';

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

          dmeshAndroidSdk = pkgs.writeShellScriptBin "dmesh-android-sdk" ''
            set -euo pipefail

            _dmesh_dev="''${DMESH_DEV:-''${HOME:-/tmp}/opt/dmesh-dev}"
            sdk_root="''${DMESH_ANDROID_SDK:-}"
            if [ -z "$sdk_root" ] && [ -d "''${HOME:-}/opt/android-sdk" ]; then
              sdk_root="''${HOME}/opt/android-sdk"
            elif [ -z "$sdk_root" ] && [ -d "$_dmesh_dev/android-sdk" ]; then
              sdk_root="$_dmesh_dev/android-sdk"
            fi
            sdk_root="''${sdk_root:-$PWD/target/android-sdk}"
            mkdir -p "$sdk_root"

            sdkmanager=${findSdkmanager}

            yes | "$sdkmanager" --sdk_root="$sdk_root" --licenses >/dev/null || true
            "$sdkmanager" --sdk_root="$sdk_root" ${
              pkgs.lib.concatStringsSep " " (map pkgs.lib.escapeShellArg sdkPackages)
            }

            rustup target add \
              aarch64-linux-android \
              armv7-linux-androideabi \
              i686-linux-android \
              x86_64-linux-android

            echo "Installed Android SDK components in $sdk_root"
          '';

          deps = pkgs.symlinkJoin {
            name = "dmesh-deps";
            paths = [
              androidSdk
              dmeshAndroidSdk
              dmeshSetenv
              pkgs.bashInteractive
              pkgs.bluez
              pkgs.cargo-ndk
              pkgs.coreutils
              pkgs.findutils
              pkgs.gawk
              pkgs.git
              pkgs.gnugrep
              pkgs.gnused
              pkgs.gradle
              pkgs.iw
              jdk17-bin
              pkgs.openssh
              pkgs.python3
              pkgs.ripgrep
              pkgs.rustc
              pkgs.socat
              # Packet-level NAN diagnostics and Android PHY-rate capture.
              pkgs.tshark
              pkgs.rustup
              pkgs.unzip
              pkgs.which
              wpa-supplicant-nan
              pkgs.zip
              pkgs.stdenv.cc
              # `/usr/bin/time` is not guaranteed in the base runner; keep
              # timing evidence for device flashing reproducible.
              (pkgs.lib.hiPrio pkgs.time)
              musl-toolchain
            ];
            # Win command-name collisions with the sibling ssh-mesh BusyBox
            # runtime bundle. DMesh diagnostics require GNU coreutils and GNU
            # time semantics (notably timeout --foreground and time -f).
            meta.priority = 1;
          };

          # Host Linux binaries for the device mesh services and terminal
          # tooling. This builds the same artifacts as `scripts/build.sh musl`
          # (without the musl/Android toolchain: NixOS targets run the GNU
          # build), so deployments can come from the flake like other DMesh
          # dependencies instead of prebuilt `target/` files.
          # Static musl builds (static-pie like ssh-mesh): these binaries
          # ship inside the initos erofs root and the minimal mesh systems,
          # where no glibc/nix loader exists. A dynamic lmesh here is a bug,
          # not a feature - do not paper over it with bundled loaders.
          mkDmesh = sourceRoot: sshMeshRoot: pkgs.pkgsCross.musl64.rustPlatform.buildRustPackage {
            pname = "dmesh";
            version = "0.1.0";
            src = pkgs.lib.cleanSourceWith {
              src = sourceRoot;
              filter = path: type:
                let name = builtins.baseNameOf (toString path);
                in !(builtins.elem name [ ".git" "target" "result" ".vscode" ".agents" "android" ]);
            };
            nativeBuildInputs = [ pkgs.makeWrapper ];
            cargoLock = {
              lockFile = ./Cargo.lock;
              allowBuiltinFetchGit = true;
            };
            postPatch = pkgs.lib.optionalString (sshMeshRoot != null) ''
              cat >> Cargo.toml <<'EOF'
              [patch."https://github.com/costinm/ssh-mesh"]
              ssh-mesh = { path = "${sshMeshRoot}/crates/ssh-mesh" }
              mesh = { path = "${sshMeshRoot}/crates/mesh" }
              quic-base = { path = "${sshMeshRoot}/crates/quic-base" }
              quic-mux = { path = "${sshMeshRoot}/crates/quic-mux" }
              quic-link = { path = "${sshMeshRoot}/crates/quic-link" }
              quic-relay = { path = "${sshMeshRoot}/crates/quic-relay" }
              quic-tools = { path = "${sshMeshRoot}/crates/quic-tools" }
              EOF
            '';
            doCheck = false;
            env.RUSTFLAGS = "-C target-feature=+crt-static";
            cargoBuildFlags = [
              "-p" "lmesh"
              "-p" "mesh-tun"
              "-p" "dmeshtui"
            ];
            postInstall = ''
              install -Dm644 crates/lmesh/resources/tools.json "$out/share/mesh/schemas/lmesh/1/tools.json"
              install -Dm644 crates/lmesh/mesh-init/lmesh-net.toml "$out/etc/mesh-init/lmesh.toml"
              install -Dm644 docs/lmesh-net-golden-path.md "$out/share/doc/lmesh-net-golden-path.md"
              ln -sfn ../share/mesh/schemas "$out/etc/schemas"
              mkdir -p "$out/opt"
              ln -sfn .. "$out/opt/dmesh"
              for tool in wpa_supplicant wpa_cli; do
                if [ -x "${wpa-supplicant-nan}/sbin/$tool" ]; then
                  install -Dm755 "${wpa-supplicant-nan}/sbin/$tool" "$out/bin/$tool"
                elif [ -x "${wpa-supplicant-nan}/bin/$tool" ]; then
                  install -Dm755 "${wpa-supplicant-nan}/bin/$tool" "$out/bin/$tool"
                else
                  echo "missing $tool in ${wpa-supplicant-nan}" >&2
                  exit 1
                fi
              done
            '';
            meta.priority = 5;
          };
          dmesh = mkDmesh self null;
          localSourceRoot = builtins.getEnv "DMESH_SOURCE_ROOT";
          sshMeshSourceRoot = builtins.getEnv "DMESH_SSH_MESH_DIR";
          localSource =
            if localSourceRoot == "" then self else
              builtins.path {
                path = localSourceRoot;
                name = "dmesh-source";
                filter = path: type:
                  let name = builtins.baseNameOf (toString path);
                  in !(builtins.elem name [ ".git" "target" "result" ".vscode" ".agents" "android" ]);
              };
          sshMeshSource =
            if sshMeshSourceRoot == "" then null else
              builtins.path {
                path = sshMeshSourceRoot;
                name = "ssh-mesh-source";
                filter = path: type:
                  let name = builtins.baseNameOf (toString path);
                  in !(builtins.elem name [ ".git" "target" "result" ".vscode" ".agents" ]);
              };
          musl-toolchain = pkgs.runCommand "dmesh-musl-toolchain" { } ''
            mkdir -p "$out/bin"
            for tool in ${pkgs.pkgsCross.musl64.stdenv.cc}/bin/*; do
              ln -s "$tool" "$out/bin/$(basename "$tool")"
            done
            for tool in gcc g++ cc c++ cpp ar as ld ld.bfd ld.gold nm objcopy objdump ranlib readelf size strings strip; do
              if [ -e "$out/bin/x86_64-unknown-linux-musl-$tool" ] &&
                 [ ! -e "$out/bin/x86_64-linux-musl-$tool" ]; then
                ln -s "x86_64-unknown-linux-musl-$tool" "$out/bin/x86_64-linux-musl-$tool"
              fi
            done
          '';
          # `pkgs.jdk17`'s top-level bin is itself a symlink into lib/openjdk,
          # which symlinkJoin silently drops when another path already owns
          # bin/. Give the JDK a real bin/ directory so `java` lands in deps.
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

          muslDeps = pkgs.symlinkJoin {
            name = "dmesh-musl-deps";
            paths = [
              pkgs.stdenv.cc
              (pkgs.lib.hiPrio pkgs.time)
              pkgs.coreutils
              pkgs.findutils
              pkgs.git
              pkgs.gnugrep
              pkgs.gnused
              pkgs.ripgrep
              pkgs.rustc
              pkgs.rustup
              pkgs.which
              musl-toolchain
            ];
            meta.priority = 1;
          };
        in
        {
          inherit deps musl-toolchain wpa-supplicant-nan dmesh;
          musl-deps = muslDeps;
          android-sdk = androidSdkPkg;
          dev-android-sdk = devAndroidSdk;
          default = dmesh;
        }
      );

      devShells = forAllSystems (
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
            config = {
              android_sdk.accept_license = true;
              allowUnfree = true;
            };
          };
          deps = self.packages.${system}.deps;
        in
        {
          default = pkgs.mkShell {
            packages = [ deps ];
            shellHook = ''
              if [ -f target/nix/profile/bin/dmesh-setenv ]; then
                . target/nix/profile/bin/dmesh-setenv
              fi
              export CARGO_HOME="''${CARGO_HOME:-$PWD/target/.cargo}"
              export GRADLE_USER_HOME="''${GRADLE_USER_HOME:-$PWD/target/.gradle}"
            '';
          };
        }
      );
    };
}
