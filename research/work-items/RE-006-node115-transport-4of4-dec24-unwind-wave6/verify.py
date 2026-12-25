#!/usr/bin/env python3
"""Unwind records of the two transport functions of node #115 that the registry gives another owner or tag.

  verify.py [--self-test] [--rebuild] [--write]     (closure.py of RE-006-node115-transport-unwind-closure-dec24)
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
WI = HERE.parent
sys.path.insert(0, str(WI / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

READERS = WI / 'RE-006-node115-transport-4of4-dec24-data-wave3/harness/elf-rmp-struct-readers'
WINDOWS = {0x2b698f0: 'tcp-timed', 0x480c6f0: 'readers'}


def crate(path):
    return lambda out, env: [closure.cargo(path, out, dict(env, RUSTFLAGS='-Csave-temps'))]


HARNESSES = {'tcp-timed': crate(HERE / 'harness/tcp-timed'), 'readers': crate(READERS)}

if __name__ == '__main__':
    sys.exit(closure.main(HERE, 'transport', WINDOWS, HARNESSES))
