#!/usr/bin/env python3
"""Unwind record of the line count 0x1500e50 of node #115, from the build of RE-009-i3910-storage-dec24-file-line-count.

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

WINDOWS = {0x1500e50: 'file-line-count'}


def file_line_count(out, env):
    """The packet's build() compiles in a temporary folder. Give it one that stays."""
    path = HERE.parent / 'RE-009-i3910-storage-dec24-file-line-count/verify.py'
    spec = importlib.util.spec_from_file_location('file_line_count', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    (out / 'build').mkdir()
    module.v.tempfile = SimpleNamespace(TemporaryDirectory=lambda: nullcontext(str(out / 'build')))
    module.v.build([])
    return [out / 'build']


if __name__ == '__main__':
    sys.exit(closure.main(HERE, 'foundation', WINDOWS, {'file-line-count': file_line_count}))
