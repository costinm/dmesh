#!/usr/bin/env python3
"""Regenerate discovery schema artifacts from canonical proto/discovery.proto."""
import os
import shutil
import subprocess
import sys
from pathlib import Path


def find_fval_gen(root: Path) -> tuple[list[str], Path | None]:
    explicit = os.environ.get('DMESH_API_GEN')
    if explicit:
        return [explicit], None
    fval_root = Path(os.environ.get('DMESH_FVAL_DIR') or os.environ.get('FVAL_DIR') or (root.parent / 'fval'))
    for rel in ('target/release/fval-gen', 'target/debug/fval-gen'):
        candidate = fval_root / rel
        if candidate.is_file():
            return [str(candidate)], None
    gen_bin = shutil.which('fval-gen')
    if gen_bin:
        return [gen_bin], None
    if (fval_root / 'crates/fval-gen/Cargo.toml').is_file():
        return ['cargo', 'run', '-p', 'fval-gen', '--'], fval_root
    raise SystemExit('fval-gen is required; build /ws/fval or set DMESH_API_GEN')


def main() -> int:
    check = '--check' in sys.argv
    root = Path(__file__).resolve().parent.parent
    cmd_prefix, cwd = find_fval_gen(root)
    env = os.environ.copy()
    if cwd is not None:
        env.pop('CARGO_TARGET_DIR', None)

    lmesh_cmd = [sys.executable, str(root / 'scripts/generate-lmesh-tools.py')]
    if check:
        lmesh_cmd.append('--check')
    subprocess.run(lmesh_cmd, check=True)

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
