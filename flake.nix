{
  description = "DMesh device-mesh static MUSL package";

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
      perSystem = forAllSystems (
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
          };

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

          # Host Linux binaries for the device mesh services and terminal
          # tooling. This builds the same artifacts as `scripts/build.sh musl`
          # and packages them via `scripts/build.sh dist`, so Nix and native
          # CFS builds share one staging layout.
          # Static musl builds (static-pie like ssh-mesh): these binaries
          # ship inside the initos erofs root and the minimal mesh systems,
          # where no glibc/nix loader exists. A dynamic lmesh here is a bug,
          # not a feature - do not paper over it with bundled loaders.
          mkDmesh =
            {
              sourceRoot ? self,
              sshMeshRoot ? null,
              fvalGenBin ? null,
            }:
            let
              dmeshSrc = pkgs.lib.cleanSourceWith {
                src = sourceRoot;
                filter = path: type:
                  let name = builtins.baseNameOf (toString path);
                  in !(builtins.elem name [ ".git" "target" "result" ".vscode" ".agents" "android" "mesh" ]);
              };
            in
            pkgs.pkgsStatic.rustPlatform.buildRustPackage {
              pname = "dmesh";
              version = "0.1.0";
              src = dmeshSrc;
              nativeBuildInputs = [ pkgs.makeWrapper pkgs.binutils ];
              cargoLock = {
                lockFile = "${dmeshSrc}/Cargo.lock";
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
              dontCargoInstall = true;
              dontPatchShebangs = true;
              env.RUSTFLAGS = "-C target-feature=+crt-static";
              cargoBuildFlags = [
                "-p" "lmesh"
                "-p" "mesh-uart"
                "-p" "mesh-tun"
                "-p" "dmeshtui"
                "-p" "android-control"
                "--bins"
              ];
              installPhase = ''
                runHook preInstall
                export CARGO_TARGET_DIR="$(realpath "''${CARGO_TARGET_DIR:-target}")"
                export DMESH_TARGET="${pkgs.pkgsStatic.stdenv.hostPlatform.rust.rustcTargetSpec}"
                export DMESH_WPA_SUPPLICANT_DIR="${wpa-supplicant-nan}"
                ${pkgs.lib.optionalString (fvalGenBin != null) ''export DMESH_API_GEN="${fvalGenBin}"''}
                bash ./scripts/build.sh dist "$TMPDIR/dist"
                mkdir -p "$out"
                cp -a "$TMPDIR/dist/." "$out/"
                mkdir -p "$out/opt"
                ln -sfn .. "$out/opt/dmesh"
                runHook postInstall
              '';
              postFixup = ''
                for tool in lmesh mesh-uart mesh-tun dmeshtui android-control-cli wpa_supplicant wpa_cli; do
                  test -x "$out/bin/$tool"
                  headers=$(readelf -lW -dW "$out/bin/$tool") || exit 1
                  if grep -Eq 'INTERP|[(]NEEDED[)]' <<< "$headers"; then
                    echo "ERROR: dmesh $tool must be static" >&2
                    exit 1
                  fi
                done
              '';
              meta.priority = 5;
            };
          dmesh = mkDmesh { };
        in
        {
          packages = {
            inherit wpa-supplicant-nan dmesh;
            default = dmesh;
          };
          lib = {
            inherit mkDmesh;
          };
        }
      );
    in
    {
      packages = forAllSystems (system: perSystem.${system}.packages);
      lib = forAllSystems (system: perSystem.${system}.lib);
    };
}
