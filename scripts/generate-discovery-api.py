#!/usr/bin/env python3
"""Regenerate the discovery family without regenerating unrelated platform APIs.

The full harness currently references the retired firmware abi/API.md transport
source. This subset generator consumes the same root API.md and fval-gen;
it preserves other families until that separate transport migration is resolved.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import sys

check = '--check' in sys.argv

def output(path, text):
    if check:
        if path.read_text() != text:
            raise SystemExit(f'{path} is stale; regenerate the discovery API')
    else:
        path.write_text(text)

root = Path(__file__).resolve().parent.parent
source = (root / 'API.md').read_text()
source = '# `discovery` API (6)' + source.split('# `discovery` API (6)', 1)[1].split('# `telemetry` API (7)', 1)[0]
generator = os.environ.get('DMESH_API_GEN')
if not generator:
    fval_root = Path(os.environ.get('DMESH_FVAL_DIR') or os.environ.get('FVAL_DIR') or (root.parent / 'fval'))
    for rel in ('target/release/fval-gen', 'target/debug/fval-gen'):
        candidate = fval_root / rel
        if candidate.is_file():
            generator = str(candidate)
            break
if not generator:
    generator = shutil.which('fval-gen')
if not generator:
    ssh_mesh_root = Path(os.environ.get('DMESH_SSH_MESH_DIR', '/ws/rust/ssh-mesh'))
    for rel in (
        'target/x86_64-unknown-linux-musl/release/fval-gen',
        'target/x86_64-unknown-linux-musl/debug/fval-gen',
        'target/x86_64-unknown-linux-musl/debug/mesh-api-gen',
    ):
        candidate = ssh_mesh_root / rel
        if candidate.is_file():
            generator = str(candidate)
            break
if not generator:
    generator = shutil.which('mesh-api-gen')
if not generator:
    raise SystemExit('fval-gen is required; source env.sh or set DMESH_API_GEN')
(root / 'target').mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir=root / 'target', prefix='discovery-api-') as temp:
    directory = Path(temp)
    (directory / 'API.md').write_text(source)
    subprocess.run([generator, '--api', str(directory / 'API.md'), '--out-tools', str(directory / 'tools.json')],
                   check=True)
    generated = json.loads((directory / 'tools.json').read_text())
    by_name = {tool['name']: tool for tool in generated}
    for relative in ['crates/lmesh/resources/tools.json']:
        path = root / relative
        catalog = json.loads(path.read_text())
        tools = catalog['tools'] if isinstance(catalog, dict) else catalog
        for old in tools:
            if old['name'] in by_name:
                old.update(by_name[old['name']])
        output(path, json.dumps(catalog, indent=2) + '\n')
    fval_args = [generator, '--api', str(directory / 'API.md'),
                 '--out-schema-fval-dir', str(root / 'android/app-dmesh/src/main/assets/schemas')]
    if check:
        fval_args.insert(1, '--check')
    subprocess.run(fval_args, check=True)
