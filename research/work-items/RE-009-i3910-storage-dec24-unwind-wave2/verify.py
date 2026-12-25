#!/usr/bin/env python3
"""Unwind records of the EVM checkpoint save 0x38c2e00 and the slot batch deletion 0x3d4c440 of node #115.

  verify.py [--self-test] [--rebuild] [--write]     (closure.py of RE-006-node115-transport-unwind-closure-dec24)
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

BATCH = HERE.parent / 'RE-009-i3923-abci-slot-batch'
WINDOWS = {0x38c2e00: 'snapshot', 0x3d4c440: 'slot-batch'}


def snapshot(out, env):
    """The program of RE-009-node115-current-evm-snapshot over the crates of this repository."""
    return [closure.cargo(HERE / 'harness/snapshot', out, env, '--bin', 'current-evm-snapshot')]


def slot_batch(out, env):
    """The final link of RE-009-i3923-abci-slot-batch, with the four sources that its build.py generates."""
    probe = out / 'probe'
    probe.mkdir()
    closure.run([sys.executable, '-B', HERE / 'sources.py', probe], env)
    recorded = json.loads((BATCH / 'census.json').read_text())['build']['inputs']
    for name, digest in recorded.items():
        written = hashlib.sha256((probe / name).read_bytes()).hexdigest()
        closure.require(written == digest, f'{name}: not the recorded source')
    deps = closure.cargo(HERE / 'harness/deps', out / 'deps', env)

    def extern(*names):
        found = {n: sorted(deps.glob(f'lib{n}-*.rlib')) for n in names}
        closure.require(all(len(f) == 1 for f in found.values()), 'one rlib of each crate')
        return [f'--extern={n}={f[0]}' for n, f in found.items()]

    common = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes', f'-Ldependency={deps}',
              f'-Ldependency={out}/deps/release/deps', '-L.']
    closure.run([*common, '--crate-type=rlib', '-Ccodegen-units=16', '--crate-name=rows18',
                 *extern('alloy_primitives'), 'rows.rs'], env, probe)
    closure.run([*common, '-Clto=thin', '-Ccodegen-units=3', '-Csave-temps', f'-Clinker={closure.LINKER}',
                 '-Clink-arg=-Wl,--unresolved-symbols=ignore-all', '--extern=rows18=librows18.rlib',
                 *extern('blake3', 'revm_bytecode', 'rocksdb', 'alloy_primitives', 'base64', 'rmp_serde', 'serde'),
                 'linked.rs'], env, probe)
    return [probe]


if __name__ == '__main__':
    sys.exit(closure.main(HERE, 'storage', WINDOWS, {'snapshot': snapshot, 'slot-batch': slot_batch}))
