#!/usr/bin/env python3
"""Unwind record of the row tracker probe 0x51eb190 of node #115, from the build of RE-009-i3910-storage-dec24-row-count-u64.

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

WINDOWS = {0x51eb190: 'row-count-u64'}


def row_count(out, env):
    """The packet's build() compiles in a temporary folder. Give it one that stays."""
    path = HERE.parent / 'RE-009-i3910-storage-dec24-row-count-u64/verify.py'
    spec = importlib.util.spec_from_file_location('row_count', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    (out / 'build').mkdir()
    module.tempfile = SimpleNamespace(TemporaryDirectory=lambda: nullcontext(str(out / 'build')))
    module.build([])
    return [out / 'build']


if __name__ == '__main__':
    sys.exit(closure.main(HERE, 'storage', WINDOWS, {'row-count-u64': row_count}))
