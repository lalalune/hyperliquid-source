#!/usr/bin/env python3
"""The last constant that storage functions of node #115 name: verify.py [--self-test] [--rebuild] [--write]

The checker is data.py of RE-006-node115-transport-4of4-dec24-data-wave1.
"""
import importlib.util
from pathlib import Path
import shutil
import sys

WI = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(WI / 'RE-006-node115-transport-4of4-dec24-data-wave1'))
sys.path.insert(0, str(HERE))
import data  # noqa: E402
import imported  # noqa: E402,F401  (replaces data.items)

ID = 'node115-storage-4of4-data-wave3'
SHARD = 'research/data-windows/fp-storage-4of4-dec24-data-wave3.json'
JOURNAL = WI / 'RE-009-i3910-journal-frames'


def unwind():
    """verify.py of the second storage unwind wave, for its crates and helpers."""
    path = WI / 'RE-009-node115-storage-4of4-dec24-unwind-wave2/verify.py'
    spec = importlib.util.spec_from_file_location('unwind_wave2', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def slot(out, env):
    """build.sh of RE-009-i3910-journal-frames, its slot record, over the crates of the unwind packet."""
    wave = unwind()
    deps, folder = data.closure.cargo(wave.HERE / 'harness/frames', out / 'deps', env), out / 'slot'
    folder.mkdir()
    wave.allocator(folder)
    shutil.copy(JOURNAL / 'frame.rs', folder)
    common = ['--edition=2024', '-Ccodegen-units=16']
    wave.rustc(folder, env, *common, '--crate-type=rlib', '-Clinker-plugin-lto', JOURNAL / 'lf.rs',
               '-o', folder / 'liblf.rlib')
    wave.rustc(folder, env, *common, '-Clto=thin', '-Csave-temps', '-Cllvm-args=-inline-threshold=260', '--cfg', 'slot',
               *wave.externs(deps, 'chrono', 'node115_base', 'serde', 'alloy_primitives', 'serde_json'),
               f'--extern=lf={folder}/liblf.rlib', '--crate-type=staticlib', folder / 'frame.rs',
               '-o', folder / 'libframe.a')
    return [folder]


HARNESSES = {'slot': (slot, '.*', (0x38dcca0,))}

if __name__ == '__main__':
    sys.exit(data.main(HERE, 'verify', 'storage', SHARD, ID, HARNESSES, lambda row: None))
