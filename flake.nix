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
    in
    {
      packages = forAllSystems (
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
          # (without the musl/Android toolchain: NixOS targets run the GNU
          # build), so deployments can come from the flake like other DMesh
          # dependencies instead of prebuilt `target/` files.
          # Static musl builds (static-pie like ssh-mesh): these binaries
          # ship inside the initos erofs root and the minimal mesh systems,
          # where no glibc/nix loader exists. A dynamic lmesh here is a bug,
          # not a feature - do not paper over it with bundled loaders.
          mkDmesh = sourceRoot: sshMeshRoot: pkgs.pkgsStatic.rustPlatform.buildRustPackage {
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
              install -Dm644 crates/lmesh/resources/schema.fval "$out/share/mesh/schemas/lmesh/1/schema.fval"
              install -Dm644 crates/lmesh/resources/net-status.cel "$out/share/mesh/schemas/lmesh/1/net-status.cel"
              install -Dm644 crates/lmesh/mesh-init/lmesh.toml "$out/etc/mesh-init/lmesh.toml"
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
        in
        {
          inherit wpa-supplicant-nan dmesh;
          default = dmesh;
        }
      );
    };
}
