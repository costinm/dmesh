#!/usr/bin/env python3
"""Generate Linux Rust codecs, the edge schema and Android assets with fval-gen."""
import os
import shutil
import subprocess
import sys
from pathlib import Path


def find_fval_gen(root: Path) -> tuple[list[str], Path | None]:
    explicit = os.environ.get('DMESH_API_GEN')
    if explicit:
        return [explicit], None
    gen_bin = shutil.which('fval-gen')
    if gen_bin:
        return [gen_bin], None
    fval_root = Path(os.environ.get('DMESH_FVAL_DIR') or os.environ.get('FVAL_DIR') or (root.parent / 'fval'))
    for rel in ('target/release/fval-gen', 'target/debug/fval-gen'):
        candidate = fval_root / rel
        if candidate.is_file():
            return [str(candidate)], None
    if (fval_root / 'crates/fval-gen/Cargo.toml').is_file():
        return ['cargo', 'run', '--manifest-path', str(fval_root / 'crates/fval-gen/Cargo.toml'), '--'], root
    raise SystemExit('fval-gen is required; build /ws/fval or set DMESH_API_GEN')


def main() -> int:
    check = '--check' in sys.argv
    root = Path(__file__).resolve().parent.parent
    cmd_prefix, cwd = find_fval_gen(root)
    env = os.environ.copy()
    if cwd is not None:
        env.pop('CARGO_TARGET_DIR', None)

    linux = ('lmesh', 'link', 'object', 'wifi')
    common = ('settings', 'transport', 'discovery', 'nan', 'telemetry', 'log',
              'runtime', 'probe', 'module', 'boot', 'ble', 'diagnostic', 'radio',
              'companion', 'net')
    sources = [root / f'proto/{name}.proto' for name in common]
    sources.extend(root / f'proto/linux/{name}.proto' for name in linux)
    args = [arg for source in sources for arg in ('--proto', str(source.relative_to(root)))]
    subprocess.run([*cmd_prefix, *args, '--out-schema-fval',
                    str(root / 'crates/lmesh/resources/schema.fval'),
                    *(['--check'] if check else [])], cwd=root, env=env, check=True)

    for name in linux:
        output = root / 'crates/lmesh-wifi/src/mesh_core/api' / f'{name}.rs'
        subprocess.run([*cmd_prefix, '--proto', str(root / f'proto/linux/{name}.proto'),
                        '--out-rust', str(output), '--rust-tags', *(['--check'] if check else [])],
                       cwd=cwd, env=env, check=True)

    fval_args = list(cmd_prefix) + [
        '--proto', str(root / 'proto/discovery.proto'),
        '--out-schema-fval-dir', str(root / 'android/app-dmesh/src/main/assets/schemas'),
    ]
    if check:
        fval_args.append('--check')
    subprocess.run(fval_args, cwd=cwd, env=env, check=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
