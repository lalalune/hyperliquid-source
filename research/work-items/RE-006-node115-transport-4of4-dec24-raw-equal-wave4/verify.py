#!/usr/bin/env python3
"""Blind placement of four decode cleanups of node #115: verify.py [--self-test] [--rebuild] [--write]

Placement rules are in deep.py of the third storage wave; build, records and command line in raw_equal.py of the first.
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'RE-009-node115-storage-4of4-dec24-raw-equal-wave3')]
import deep  # noqa: E402

raw_equal, closure = deep.raw_equal, deep.raw_equal.closure


def crate(folder):
    return lambda out, env: [closure.cargo(folder, out, env)]


HARNESSES = {'abci-decode': (crate(HERE / 'harness/abci-decode'), 'abci_decode'),
             'consensus-decode': (crate(HERE / 'harness/consensus-decode'), 'consensus_decode'),
             'shared-encode': (crate(HERE.parent / 'RE-006-node115-transport-4of4-dec24-data-wave3/harness/shared-encode'),
                               'rejection')}
WINDOWS = {0x4f2d8c0: ('abci-decode', None, None), 0x4f34450: ('abci-decode', None, None),
           0x26a97a0: ('consensus-decode', None, None), 0x26b00b0: ('shared-encode', None, None)}
raw_equal.placer.Placer, raw_equal.verdict = deep.Placer, deep.verdict

if __name__ == '__main__':
    sys.exit(raw_equal.main(HERE, 'verify', 'transport', WINDOWS, HARNESSES))
