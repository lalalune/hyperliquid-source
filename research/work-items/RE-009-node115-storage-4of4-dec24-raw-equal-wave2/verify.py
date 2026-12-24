#!/usr/bin/env python3
"""Blind relocation placement of two storage iterators of node #115: verify.py [--self-test] [--rebuild] [--write]"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave1')]
import raw_equal  # noqa: E402
import rules  # noqa: E402

# The harness static that stands for the cached argument cell of RE-001-node115-foundation-build-mode.
rules.Placer.CELLS = {'_ZN5table7STARTUP': 0x64f01c0}
raw_equal.placer.Placer = rules.Placer

spec = importlib.util.spec_from_file_location(
    'storage_unwind_closure', HERE.parent / 'RE-009-node115-storage-unwind-closure-dec24/verify.py')
unwind = importlib.util.module_from_spec(spec)
spec.loader.exec_module(unwind)
# window -> (harness, unit of the linked program, literal the function names)
WINDOWS = {0x51eb7f0: ('hub', None, None), 0x51ebd90: ('hub', None, None)}
# The harness builds an evm and a hub probe; the windows are in the hub probe.
HARNESSES = {'hub': (lambda out, env: unwind.HARNESSES['table-entry'](out, env)[1:], 'probe')}

if __name__ == '__main__':
    sys.exit(raw_equal.main(HERE, 'verify', 'storage', WINDOWS, HARNESSES))
