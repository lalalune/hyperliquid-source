#!/usr/bin/env python3
"""Blind placement of two storage windows of node #115: verify.py [--self-test] [--rebuild] [--write]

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


HARNESSES = {'db-shard-guards': (crate(HERE.parent / 'RE-009-node115-storage-4of4-dec24-data-wave2/harness/db-shard-guards'),
                                 'storage_guards'),
             'db-prefix-key': (crate(HERE / 'harness/db-prefix-key'), 'prefix_key')}
WINDOWS = {0x1696db0: ('db-shard-guards', None, None), 0x57c4620: ('db-prefix-key', None, None)}
raw_equal.placer.Placer, raw_equal.verdict = deep.Placer, deep.verdict

if __name__ == '__main__':
    sys.exit(raw_equal.main(HERE, 'verify', 'storage', WINDOWS, HARNESSES))
