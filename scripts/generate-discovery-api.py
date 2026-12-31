#!/usr/bin/env python3
"""Generate the FVal 1.0 edge schema and Android schema assets with fval-gen."""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def find_fval_gen(root: Path) -> tuple[list[str], Path | None]:
    explicit = os.environ.get('DMESH_API_GEN')
    if explicit:
        return [explicit], None
    for candidate in (
        root.parent / 'rust' / 'ssh-mesh' / 'target' / 'release' / 'fval-gen',
        root.parent / 'rust' / 'ssh-mesh' / 'target' / 'debug' / 'fval-gen',
    ):
        if candidate.is_file():
            return [str(candidate)], None
    fval_root = Path(os.environ.get('DMESH_FVAL_DIR') or os.environ.get('FVAL_DIR') or (root.parent / 'fval'))
    for rel in ('target/release/fval-gen', 'target/debug/fval-gen'):
        candidate = fval_root / rel
        if candidate.is_file():
            return [str(candidate)], None
    gen_bin = shutil.which('fval-gen')
    if gen_bin:
        return [gen_bin], None
    if (fval_root / 'crates/fval-gen/Cargo.toml').is_file():
        return ['cargo', 'run', '--manifest-path', str(fval_root / 'crates/fval-gen/Cargo.toml'), '--'], root
    raise SystemExit('fval-gen is required; build /ws/fval or set DMESH_API_GEN')


def find_ssh_mesh_proto(root: Path, name: str) -> Path:
    for base in (
        os.environ.get('DMESH_SSH_MESH_DIR'),
        str(root.parent / 'rust' / 'ssh-mesh'),
        str(root.parent / 'ssh-mesh'),
    ):
        if not base:
            continue
        candidate = Path(base) / 'proto' / f'{name}.proto'
        if candidate.is_file():
            return candidate
    raise SystemExit(
        f'ssh-mesh proto/{name}.proto is required; set DMESH_SSH_MESH_DIR or check out /ws/rust/ssh-mesh'
    )


def sync_or_check(src: Path, dst: Path, check: bool) -> None:
    data = src.read_bytes()
    if check:
        if not dst.is_file() or dst.read_bytes() != data:
            raise SystemExit(f'out-of-date generated file: {dst}')
    else:
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)


def main() -> int:
    check = '--check' in sys.argv
    root = Path(__file__).resolve().parent.parent
    cmd_prefix, cwd = find_fval_gen(root)
    env = os.environ.copy()
    if cwd is not None:
        env.pop('CARGO_TARGET_DIR', None)

    probe_proto = find_ssh_mesh_proto(root, 'probe')
    telemetry_proto = find_ssh_mesh_proto(root, 'telemetry')
    auth_proto = find_ssh_mesh_proto(root, 'auth')
    lmesh_common = (
        'lmesh',
        'transport',
        'discovery',
        'radio-telemetry',
        'ble',
        'companion',
        'provision',
        'net',
        'uart',
    )
    sources = [root / f'proto/{name}.proto' for name in lmesh_common]
    sources.extend([probe_proto, telemetry_proto])
    args = [arg for source in sources for arg in ('--proto', str(source))]

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        subprocess.run([*cmd_prefix, *args, '--out-schema-dir', str(tmp_dir),
                        '--out-schema-stem', 'lmesh'], cwd=root, env=env, check=True)
        sync_or_check(tmp_dir / 'lmesh.schema.fval',
                      root / 'crates/lmesh/resources/schema.fval', check)
        sync_or_check(tmp_dir / 'lmesh.min.fval',
                      root / 'crates/lmesh/resources/schema.min.fval', check)

        # Validate every standalone device/config proto in proto/ compiles cleanly with fval-gen.
        for proto_file in sorted((root / 'proto').glob('*.proto')):
            stem = proto_file.stem
            out_dir = tmp_dir / f'validate_{stem}'
            out_dir.mkdir(parents=True, exist_ok=True)
            subprocess.run([*cmd_prefix, '--proto', str(proto_file),
                            '--out-schema-dir', str(out_dir),
                            '--out-schema-stem', stem], cwd=cwd, env=env, check=True)

        # Android packages top-level shared protos plus `ssh-mesh` common contracts.
        android_assets = {
            'android': root / 'proto/android.proto',
            'auth': auth_proto,
            'ble': root / 'proto/ble.proto',
            'companion': root / 'proto/companion.proto',
            'discovery': root / 'proto/discovery.proto',
            'net': root / 'proto/net.proto',
            'probe': probe_proto,
            'radio-telemetry': root / 'proto/radio-telemetry.proto',
            'telemetry': telemetry_proto,
            'transport': root / 'proto/transport.proto',
            'uart': root / 'proto/uart.proto',
        }
        assets_root = root / 'android/app-dmesh/src/main/assets/schemas'
        # Remove retired per-platform split schema directories so stale assets cannot linger.
        if not check and assets_root.is_dir():
            for stale in ('log', 'nan', 'radio', 'settings', 'status', 'usb', 'wifi'):
                stale_dir = assets_root / stale
                if stale_dir.is_dir():
                    shutil.rmtree(stale_dir)
        for name, proto in android_assets.items():
            out_dir = tmp_dir / f'android_{name}'
            out_dir.mkdir(parents=True, exist_ok=True)
            subprocess.run([*cmd_prefix, '--proto', str(proto),
                            '--out-schema-dir', str(out_dir),
                            '--out-schema-stem', name], cwd=cwd, env=env, check=True)
            sync_or_check(out_dir / f'{name}.schema.fval',
                          assets_root / name / 'schema.fval', check)
    return 0


if __name__ == '__main__':
    sys.exit(main())
