#!/usr/bin/env python3
"""Unwind records of the storage windows of node #115 that the RE-009-i3910-storage-dec24-* packets matched.

  verify.py [--self-test] [--rebuild] [--write]     (closure.py of RE-006-node115-transport-unwind-closure-dec24)
"""
from contextlib import nullcontext
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

WINDOWS = {
    0x15024a0: 'shell-files', 0x15028f0: 'shell-files', 0x1505a50: 'shell-files',
    0x22b6070: 'snapshot-convert', 0x22b6220: 'snapshot-inplace', 0x41d5d90: 'checked-block',
    0x57c49f0: 'row-writes', 0x57c5120: 'row-writes'}


def packet(name, out):
    """verify.py of the packet, whose build() compiles in a temporary folder. Give it one that stays."""
    spec = importlib.util.spec_from_file_location(
        name.replace('-', '_'), HERE.parent / f'RE-009-i3910-storage-dec24-{name}/verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    folder = out / 'build'
    folder.mkdir()
    module.tempfile = SimpleNamespace(TemporaryDirectory=lambda: nullcontext(str(folder)))
    return module, folder


def plain(name):
    def build(out, env):
        module, folder = packet(name, out)
        module.build(module.CONV if hasattr(module, 'CONV') else [])
        return [folder]
    return build


def row_writes(out, env):
    module, folder = packet('row-writes', out)
    (out / 'deps').mkdir()
    module.build([], module.serializer(out / 'deps'))
    return [folder]


HARNESSES = {'row-writes': row_writes, **{name: plain(name) for name in dict.fromkeys(WINDOWS.values())
                                          if name != 'row-writes'}}

if __name__ == '__main__':
    sys.exit(closure.main(HERE, 'storage', WINDOWS, HARNESSES))
