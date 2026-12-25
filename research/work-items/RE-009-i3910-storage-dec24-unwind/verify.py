#!/usr/bin/env python3
"""Unwind records of the six RE-009-i3910-storage-dec24-* windows of node #115 that no unwind packet had matched.

  verify.py [--self-test] [--rebuild] [--write]     (closure.py of RE-006-node115-transport-unwind-closure-dec24)
"""
from contextlib import nullcontext
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

WINDOWS = {0x1535fd0: 'shell-files', 0x231e880: 'par-collect', 0x231eb90: 'par-collect',
           0x231ef30: 'par-collect', 0x2698000: 'range-scan', 0x38c3240: 'evm-state-commit'}


def harness(name):
    """The build() of a packet's verify.py compiles in a temporary folder. Give it one that stays."""
    def build(out, env):
        spec = importlib.util.spec_from_file_location(
            name.replace('-', '_'), HERE.parent / f'RE-009-i3910-storage-dec24-{name}/verify.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        folder = out / 'build'
        folder.mkdir()
        module.tempfile = SimpleNamespace(TemporaryDirectory=lambda: nullcontext(str(folder)))
        module.build(*((module.UNITS, module.THRESHOLD) if name == 'par-collect' else ([],)))
        return [folder]
    return build


if __name__ == '__main__':
    sys.exit(closure.main(HERE, 'storage+evm', WINDOWS, {name: harness(name) for name in WINDOWS.values()}))
