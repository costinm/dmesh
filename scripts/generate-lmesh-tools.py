#!/usr/bin/env python3
"""Generate and cross-check the lmesh JSON, CBOR and FVAL catalogs."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

TIERS = ('core', 'debug', 'internal')
FORBIDDEN_DESC_SUBSTRINGS = (
    'QUIC stream handler',
    'on the local Linux mesh daemon',
)

LMESH_PROTOS = (
    'proto/settings.proto',
    'proto/transport.proto',
    'proto/discovery.proto',
    'proto/nan.proto',
    'proto/telemetry.proto',
    'proto/log.proto',
    'proto/runtime.proto',
    'proto/probe.proto',
    'proto/module.proto',
    'proto/boot.proto',
    'proto/ble.proto',
    'proto/diagnostic.proto',
    'proto/radio.proto',
    'proto/companion.proto',
    'proto/net.proto',
    'proto/linux/lmesh.proto',
    'proto/linux/link.proto',
    'proto/linux/object.proto',
    'proto/linux/wifi.proto',
)


def find_fval_gen(root: Path) -> tuple[list[str], Path | None]:
    explicit = os.environ.get('DMESH_API_GEN')
    if explicit:
        return [explicit], None
    fval_dir = Path(os.environ.get('DMESH_FVAL_DIR') or os.environ.get('FVAL_DIR') or (root.parent / 'fval'))
    for rel in ('target/release/fval-gen', 'target/debug/fval-gen'):
        candidate = fval_dir / rel
        if candidate.is_file():
            return [str(candidate)], None
    gen_bin = shutil.which('fval-gen')
    if gen_bin:
        return [gen_bin], None
    if (fval_dir / 'crates/fval-gen/Cargo.toml').is_file():
        return ['cargo', 'run', '-p', 'fval-gen', '--'], fval_dir
    raise SystemExit('fval-gen not found; build /ws/fval or set DMESH_API_GEN')


def main() -> int:
    check = '--check' in sys.argv
    root = Path(__file__).resolve().parent.parent
    out_tools = root / 'crates/lmesh/resources/tools.json'
    out_cbor = root / 'crates/lmesh/resources/api.cbor'
    out_fval = out_cbor.with_name('schema.fval')

    cmd_prefix, cwd = find_fval_gen(root)
    env = os.environ.copy()
    if cwd is not None:
        env.pop('CARGO_TARGET_DIR', None)

    with tempfile.TemporaryDirectory(prefix='lmesh-proto-') as tmp:
        tmp_tools = Path(tmp) / 'tools.json'
        tmp_cbor = Path(tmp) / 'api.cbor'
        tmp_fval = Path(tmp) / 'schema.fval'
        cmd = list(cmd_prefix)
        for rel in LMESH_PROTOS:
            cmd.extend(['--proto', str(root / rel)])
        cmd.extend(['--out-tools', str(tmp_tools), '--out-api-cbor', str(tmp_cbor)])
        cmd.extend(['--out-schema-fval', str(tmp_fval)])
        subprocess.run(cmd, cwd=cwd, env=env, check=True)

        tools = json.loads(tmp_tools.read_text())
        if not isinstance(tools, list) or not tools:
            raise SystemExit('generated tools catalog is empty or not a list')

        for tool in tools:
            name = tool.get('name', '<unnamed>')
            desc = (tool.get('description') or '').strip()
            if not desc:
                raise SystemExit(f'{name} has an empty description')
            for forbidden in FORBIDDEN_DESC_SUBSTRINGS:
                if forbidden in desc:
                    raise SystemExit(f'{name} description contains forbidden placeholder {forbidden!r}: {desc!r}')
            tier = tool.get('x-tier')
            if tier not in TIERS:
                raise SystemExit(f'{name} has invalid or missing x-tier: {tier!r}')

        rendered_tools = json.dumps({'tools': tools}, indent=2) + '\n'
        rendered_cbor = tmp_cbor.read_bytes()
        rendered_fval = tmp_fval.read_bytes()
        decoded = Path(tmp) / 'decoded.json'
        subprocess.run([*cmd_prefix, '--schema', str(tmp_fval), '--out-tools', str(decoded)],
                       cwd=cwd, env=env, check=True)
        if json.loads(decoded.read_text()) != tools:
            raise SystemExit('schema.fval round trip changed the lmesh tools catalog')

    if check:
        if not out_tools.is_file() or out_tools.read_text() != rendered_tools:
            raise SystemExit(f'{out_tools} is stale; run scripts/generate-lmesh-tools.py')
        if not out_cbor.is_file() or out_cbor.read_bytes() != rendered_cbor:
            raise SystemExit(f'{out_cbor} is stale; run scripts/generate-lmesh-tools.py')
        if not out_fval.is_file() or out_fval.read_bytes() != rendered_fval:
            raise SystemExit(f'{out_fval} is stale; run scripts/generate-lmesh-tools.py')
        return 0

    out_tools.parent.mkdir(parents=True, exist_ok=True)
    out_tools.write_text(rendered_tools)
    out_cbor.write_bytes(rendered_cbor)
    out_fval.write_bytes(rendered_fval)
    return 0


if __name__ == '__main__':
    sys.exit(main())
