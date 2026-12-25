#!/usr/bin/env python3
"""Blind placement of six storage windows of node #115: verify.py [--self-test] [--rebuild] [--write]

Placement rules are in alone.py of the fifth transport wave; build, records and command line in raw_equal.py of the first.
"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave5'))
import alone  # noqa: E402

raw_equal, closure = alone.raw_equal, alone.raw_equal.closure
WI, ROOT = closure.WI, closure.ROOT


def packet(name):
    """verify.py of an unwind packet, for its HARNESSES."""
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), HERE.parent / name / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.HARNESSES


def folds(out, env):
    """The three lanes of build.sh of RE-009-i3910-checkpoint-folds, its owned variant, without its host tests."""
    remap = f'-Cembed-bitcode=yes -Coverflow-checks=yes --remap-path-prefix={ROOT}/=./'
    deps = closure.cargo(ROOT / 'src/node115-db/checkpoint-hash', out / 'deps', dict(env, RUSTFLAGS=remap),
                         '-p', 'node115-abci', '-p', 'rayon')
    externs = [f'-Ldependency={deps}', f'-Ldependency={deps.parents[2]}/release/deps']
    for name in ('rayon', 'node115_abci'):
        found, = deps.glob(f'lib{name}-*.rlib')
        externs.append(f'--extern={name}={found}')
    folders = []
    for lane in ('slot', 'account', 'contract'):
        folder = out / lane
        folder.mkdir()
        (folder / 'batch.rs').write_text((WI / 'RE-009-i3910-checkpoint-folds/batch.rs').read_text())
        text = (WI / 'RE-009-node115-abci-root-node-drop/probe.rs').read_text()
        (folder / 'allocator.rs').write_text(text.split('use std::io')[0])
        closure.run(['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes', '-Clto=thin',
                     '-Ccodegen-units=16', '-Csave-temps', '--crate-type=staticlib', '--crate-name=batch',
                     '--cfg', lane, *externs, 'batch.rs', '-o', 'libbatch.a'], env, folder)
        folders.append(folder)
    return folders


SECOND = packet('RE-009-node115-storage-4of4-dec24-unwind-wave2')
THIRD = packet('RE-009-node115-storage-4of4-dec24-unwind-wave3')
HARNESSES = {'folds': (folds, 'libbatch'), 'snapshot-inplace': (THIRD['snapshot-inplace'], 'app'),
             'archive-point': (SECOND['archive-point'], 'archive_probe'), 'tables': (SECOND['tables'], 'probe')}
WINDOWS = {0x22b6220: ('snapshot-inplace', None, None), 0x2f96fe0: ('tables', None, None),
           0x3d4bb90: ('folds', None, None), 0x3d4be10: ('folds', None, None), 0x3d4c090: ('folds', None, None),
           0x57c48f0: ('archive-point', None, None)}

if __name__ == '__main__':
    sys.exit(raw_equal.main(HERE, 'verify', 'storage', WINDOWS, HARNESSES))
