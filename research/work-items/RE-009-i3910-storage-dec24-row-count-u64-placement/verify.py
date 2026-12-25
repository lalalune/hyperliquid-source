#!/usr/bin/env python3
"""Blind relocation placement of the row tracker probe 0x51eb190 of node #115: verify.py [--self-test] [--rebuild] [--write]"""
import importlib.util
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / name) for name in (
    'RE-009-node115-storage-4of4-dec24-raw-equal-wave2', 'RE-006-node115-transport-4of4-dec24-raw-equal-wave1')]


def load(name, folder):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / folder / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


import raw_equal  # noqa: E402
import rules  # noqa: E402

# The harness static that stands for the cached argument cell of RE-001-node115-foundation-build-mode.
rules.Placer.CELLS = {'_RNvCs7VtjC07w86R_5table7STARTUP': 0x64f01c0}
raw_equal.placer.Placer = rules.Placer
closure = raw_equal.closure
library = load('storage_unwind_closure', 'RE-009-node115-storage-unwind-closure-dec24')
SOURCE = HERE.parent / 'RE-009-i3910-storage-dec24-row-count-u64/harness'


def probe(out, env):
    """The probe of the row-count packet over the vendored rocksdb 0.21.0 instead of the stand-in iterator."""
    deps = closure.cargo(library.HERE / 'table-entry', out / 'deps', env, '-p', 'rocksdb')
    rocksdb, = deps.glob('librocksdb-*.rlib')
    folder = out / 'probe'
    folder.mkdir()
    flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
             '-Csymbol-mangling-version=v0', '-Ccodegen-units=16', '--cfg', 'real_rocksdb', '-L', folder, '-L', deps]
    for name in ('jem_shim', 'table'):
        extern = ['--extern', f'rocksdb={rocksdb}'] if name == 'table' else []
        closure.run([*flags, *extern, '--crate-type=rlib', f'--crate-name={name}', SOURCE / f'{name}.rs'], env, folder)
    closure.run([*flags, '--extern', 'jem_shim', '--extern', 'table', '--crate-type=bin', '--crate-name=app', '-Clto=thin',
                 '-Csave-temps', '-Clink-arg=-Wl,--unresolved-symbols=ignore-all', SOURCE / 'main.rs'], env, folder)
    return [folder]


WINDOWS = {0x51eb190: ('probe', None, None)}
HARNESSES = {'probe': (probe, 'app')}

if __name__ == '__main__':
    sys.exit(raw_equal.main(HERE, 'verify', 'storage', WINDOWS, HARNESSES))
