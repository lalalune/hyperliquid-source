#!/usr/bin/env python3
"""Unwind records of the six storage windows of node #115 that had no compared record.

  verify.py [--self-test] [--rebuild] [--write]     (see the closure.py of RE-006; --rebuild: under a minute)
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

WINDOWS = {0x232ae70: 'archive-index-clone', 0x3704210: 'table-entry', 0x3704880: 'table-entry',
           0x3704e80: 'table-entry', 0x51eb7f0: 'table-entry', 0x51ebd90: 'table-entry'}
SOURCE = closure.WI / 'RE-009-i3910-table-entry-count'


def clone(out, env):
    return [closure.cargo(HERE / 'archive-index-clone', out, env)]


def entry(out, env):
    """build.sh of RE-009-i3910-table-entry-count over vendored dependencies: its evm and hub probes."""
    deps = closure.cargo(HERE / 'table-entry', out / 'deps', env, '-p', 'rocksdb', '-p', 'tikv-jemallocator')

    def rlib(name):
        found = list(deps.glob(f'lib{name}-*.rlib'))
        closure.require(len(found) == 1, f'one {name} rlib')
        return found[0]
    for probe, cfg in (('evm', []), ('hub', ['--cfg', 'hub'])):
        folder = out / probe
        folder.mkdir()
        flags = ['rustc', '+1.95.0', '-Copt-level=3', '-Coverflow-checks=yes', '-Clto=thin', '--edition=2021',
                 '-L', f'dependency={deps}', '--extern', f"rocksdb={rlib('rocksdb')}", *cfg]
        closure.run([*flags, '--crate-type=rlib', '--crate-name=table', SOURCE / 'table.rs',
                     '-o', folder / 'libtable.rlib'], env, folder)
        closure.run([*flags, '-Ccodegen-units=4', '--crate-type=staticlib', '--crate-name=probe',
                     '--extern', f"tikv_jemallocator={rlib('tikv_jemallocator')}",
                     '--extern', f'table={folder}/libtable.rlib', SOURCE / 'count.rs', '-o', folder / 'probe.a'],
                    env, folder)
        members = closure.run(['ar', 't', 'probe.a'], env, folder).split()
        closure.run(['ar', 'x', 'probe.a', *(m for m in members if m.startswith('probe.') and
                                            m.endswith('rcgu.o'))], env, folder)
    return [out / 'evm', out / 'hub']


HARNESSES = {'archive-index-clone': clone, 'table-entry': entry}

if __name__ == '__main__':
    sys.exit(closure.main(HERE, 'storage', WINDOWS, HARNESSES))
